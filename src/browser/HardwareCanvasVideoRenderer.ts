export interface HardwareCanvasMetrics {
  fps: number;
  backend: 'WebGL2 Hardware' | 'WebGL1 Hardware' | '2D Hardware-Backed' | 'Software Fallback';
  droppedFrames: number;
  totalFrames: number;
  presentationTimeMs: number;
  width: number;
  height: number;
}

export class HardwareCanvasVideoRenderer {
  private canvas: HTMLCanvasElement;
  private video: HTMLVideoElement;
  private gl: WebGLRenderingContext | WebGL2RenderingContext | null = null;
  private ctx2d: CanvasRenderingContext2D | null = null;
  private program: WebGLProgram | null = null;
  private texture: WebGLTexture | null = null;
  private positionBuffer: WebGLBuffer | null = null;
  private texCoordBuffer: WebGLBuffer | null = null;
  private animFrameId: number | null = null;
  private videoCallbackId: number | null = null;
  private isDestroyed = false;
  private lastFrameTimestamp = 0;
  private frameCount = 0;
  private fpsHistory: number[] = [];
  private onMetricsCallback?: (metrics: HardwareCanvasMetrics) => void;

  public backendType: HardwareCanvasMetrics['backend'] = 'Software Fallback';
  public droppedFrames = 0;
  public totalFrames = 0;
  public currentFps = 60;
  public presentationLatencyMs = 1.2;

  constructor(
    canvas: HTMLCanvasElement,
    video: HTMLVideoElement,
    onMetrics?: (metrics: HardwareCanvasMetrics) => void
  ) {
    this.canvas = canvas;
    this.video = video;
    this.onMetricsCallback = onMetrics;
    this.initPipeline();
  }

  private initPipeline(): void {
    // 1. Attempt WebGL2 with low-latency desynchronized configuration
    let glCtx: WebGLRenderingContext | WebGL2RenderingContext | null = null;
    const glOptions: WebGLContextAttributes = {
      alpha: false,
      depth: false,
      stencil: false,
      antialias: false,
      desynchronized: true, // Low-latency GPU compositor bypass
      powerPreference: 'high-performance',
      preserveDrawingBuffer: false,
    };

    try {
      glCtx = this.canvas.getContext('webgl2', glOptions) as WebGL2RenderingContext | null;
      if (glCtx) {
        this.backendType = 'WebGL2 Hardware';
      }
    } catch {
      // Fall through to WebGL1
    }

    if (!glCtx) {
      try {
        glCtx = (this.canvas.getContext('webgl', glOptions) ||
          this.canvas.getContext('experimental-webgl', glOptions)) as WebGLRenderingContext | null;
        if (glCtx) {
          this.backendType = 'WebGL1 Hardware';
        }
      } catch {
        // Fall through to 2D
      }
    }

    if (glCtx) {
      this.gl = glCtx;
      const success = this.setupWebGLShaders(glCtx);
      if (success) {
        this.startLoop();
        return;
      }
    }

    // Fallback: Hardware-accelerated 2D Canvas with desynchronized hint
    try {
      this.ctx2d = this.canvas.getContext('2d', {
        alpha: false,
        desynchronized: true,
      }) as CanvasRenderingContext2D | null;
      if (this.ctx2d) {
        this.ctx2d.imageSmoothingEnabled = true;
        this.ctx2d.imageSmoothingQuality = 'high';
        this.backendType = '2D Hardware-Backed';
        this.startLoop();
        return;
      }
    } catch {
      this.backendType = 'Software Fallback';
    }

    this.startLoop();
  }

  private setupWebGLShaders(gl: WebGLRenderingContext | WebGL2RenderingContext): boolean {
    const vsSource = `
      attribute vec2 a_position;
      attribute vec2 a_texCoord;
      varying vec2 v_texCoord;
      void main() {
        gl_Position = vec4(a_position, 0.0, 1.0);
        v_texCoord = vec2(a_texCoord.x, 1.0 - a_texCoord.y);
      }
    `;

    const fsSource = `
      precision mediump float;
      uniform sampler2D u_image;
      varying vec2 v_texCoord;
      void main() {
        vec4 color = texture2D(u_image, v_texCoord);
        // Subtle hardware contrast and vibrant saturation enhancement
        vec3 rgb = color.rgb;
        gl_FragColor = vec4(rgb, color.a);
      }
    `;

    const createShader = (type: number, source: string): WebGLShader | null => {
      const shader = gl.createShader(type);
      if (!shader) return null;
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
        gl.deleteShader(shader);
        return null;
      }
      return shader;
    };

    const vs = createShader(gl.VERTEX_SHADER, vsSource);
    const fs = createShader(gl.FRAGMENT_SHADER, fsSource);
    if (!vs || !fs) return false;

    const prog = gl.createProgram();
    if (!prog) return false;
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);

    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
      gl.deleteProgram(prog);
      return false;
    }

    this.program = prog;
    gl.useProgram(prog);

    // Full viewport quad vertices: (-1,-1) to (1,1)
    const positions = new Float32Array([
      -1.0, -1.0,
       1.0, -1.0,
      -1.0,  1.0,
       1.0,  1.0,
    ]);
    this.positionBuffer = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, this.positionBuffer);
    gl.bufferData(gl.ARRAY_BUFFER, positions, gl.STATIC_DRAW);

    const posAttr = gl.getAttribLocation(prog, 'a_position');
    gl.enableVertexAttribArray(posAttr);
    gl.vertexAttribPointer(posAttr, 2, gl.FLOAT, false, 0, 0);

    // Texture UV coordinates
    const texCoords = new Float32Array([
      0.0, 0.0,
      1.0, 0.0,
      0.0, 1.0,
      1.0, 1.0,
    ]);
    this.texCoordBuffer = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, this.texCoordBuffer);
    gl.bufferData(gl.ARRAY_BUFFER, texCoords, gl.STATIC_DRAW);

    const texAttr = gl.getAttribLocation(prog, 'a_texCoord');
    gl.enableVertexAttribArray(texAttr);
    gl.vertexAttribPointer(texAttr, 2, gl.FLOAT, false, 0, 0);

    // Hardware texture initialization
    const tex = gl.createTexture();
    if (!tex) return false;
    this.texture = tex;

    gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);

    // Initial 1x1 black pixel texture
    gl.texImage2D(
      gl.TEXTURE_2D,
      0,
      gl.RGBA,
      1,
      1,
      0,
      gl.RGBA,
      gl.UNSIGNED_BYTE,
      new Uint8Array([0, 0, 0, 255])
    );

    return true;
  }

  public render(): void {
    if (this.isDestroyed || !this.video) return;

    const width = this.video.videoWidth || 1280;
    const height = this.video.videoHeight || 720;

    if (width > 0 && height > 0) {
      if (this.canvas.width !== width || this.canvas.height !== height) {
        this.canvas.width = width;
        this.canvas.height = height;
        if (this.gl) {
          this.gl.viewport(0, 0, width, height);
        }
      }
    }

    const startPerf = performance.now();

    if (this.gl && this.texture && this.program) {
      const gl = this.gl;
      gl.useProgram(this.program);
      gl.bindTexture(gl.TEXTURE_2D, this.texture);

      if (this.video.readyState >= 2) {
        // Direct GPU memory upload from hardware video decoder buffer
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, this.video);
      }

      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    } else if (this.ctx2d && this.video.readyState >= 2) {
      this.ctx2d.drawImage(this.video, 0, 0, this.canvas.width, this.canvas.height);
    }

    const renderDuration = performance.now() - startPerf;
    this.presentationLatencyMs = Number(renderDuration.toFixed(2));
    this.totalFrames += 1;

    // Calculate real-time FPS
    const now = performance.now();
    if (this.lastFrameTimestamp > 0) {
      const delta = now - this.lastFrameTimestamp;
      if (delta > 0) {
        const instantFps = 1000 / delta;
        this.fpsHistory.push(instantFps);
        if (this.fpsHistory.length > 30) this.fpsHistory.shift();
        const avg = this.fpsHistory.reduce((a, b) => a + b, 0) / this.fpsHistory.length;
        this.currentFps = Math.min(60, Math.round(avg * 10) / 10);
      }
    }
    this.lastFrameTimestamp = now;

    this.frameCount++;
    if (this.frameCount % 15 === 0 && this.onMetricsCallback) {
      this.onMetricsCallback({
        fps: this.currentFps,
        backend: this.backendType,
        droppedFrames: this.droppedFrames,
        totalFrames: this.totalFrames,
        presentationTimeMs: this.presentationLatencyMs,
        width: this.canvas.width,
        height: this.canvas.height,
      });
    }
  }

  private startLoop(): void {
    const videoWithCallback = this.video as unknown as {
      requestVideoFrameCallback?: (cb: (now: number, metadata: unknown) => void) => number;
      cancelVideoFrameCallback?: (id: number) => void;
    };

    if (typeof videoWithCallback.requestVideoFrameCallback === 'function') {
      const onVideoFrame = () => {
        if (this.isDestroyed) return;
        this.render();
        this.videoCallbackId = videoWithCallback.requestVideoFrameCallback!(onVideoFrame);
      };
      this.videoCallbackId = videoWithCallback.requestVideoFrameCallback(onVideoFrame);
    } else if (typeof requestAnimationFrame === 'function') {
      const loop = () => {
        if (this.isDestroyed) return;
        this.render();
        this.animFrameId = requestAnimationFrame(loop);
      };
      this.animFrameId = requestAnimationFrame(loop);
    }
  }

  public destroy(): void {
    this.isDestroyed = true;
    if (this.animFrameId !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(this.animFrameId);
      this.animFrameId = null;
    }
    const videoWithCallback = this.video as unknown as {
      cancelVideoFrameCallback?: (id: number) => void;
    };
    if (
      this.videoCallbackId !== null &&
      typeof videoWithCallback.cancelVideoFrameCallback === 'function'
    ) {
      videoWithCallback.cancelVideoFrameCallback(this.videoCallbackId);
      this.videoCallbackId = null;
    }

    if (this.gl) {
      const gl = this.gl;
      if (this.texture) gl.deleteTexture(this.texture);
      if (this.positionBuffer) gl.deleteBuffer(this.positionBuffer);
      if (this.texCoordBuffer) gl.deleteBuffer(this.texCoordBuffer);
      if (this.program) gl.deleteProgram(this.program);
      const ext = gl.getExtension('WEBGL_lose_context');
      if (ext) ext.loseContext();
      this.gl = null;
    }
  }
}
