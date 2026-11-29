export type PlaybackDiagnosticCode =
  | 'DRM_UNSUPPORTED'
  | 'UNSUPPORTED_FORMAT'
  | 'NETWORK_FAILED'
  | 'RESOURCE_UNAVAILABLE'
  | 'AUTH_REQUIRED'
  | 'AUDIO_UNAVAILABLE'
  | 'MEDIA_INIT_FAILED';

export interface PlaybackDiagnostic {
  code: PlaybackDiagnosticCode;
  message: string;
  detail?: string;
}

export interface VideoAudioTelemetry {
  hasAudioTrack: boolean;
  isAudible: boolean;
  statusLabel: 'Audio Active' | 'Muted (Tap to Unmute)' | 'Remote audio unavailable' | 'Detecting Audio';
}

export function detectDrmInManifest(text: string): boolean {
  if (!text) return false;
  const lower = text.toLowerCase();
  if (lower.includes('<contentprotection') && !lower.includes('mp4protection')) {
    return true;
  }
  if (
    lower.includes('edef8ba9-79d6-4ace-a3c8-27dcd51d21ed') || // Widevine
    lower.includes('9a04f079-9840-4286-ab92-e65be0885f95') || // PlayReady
    lower.includes('94ce86fb-07ff-4f43-adb8-93d2fa968ca2') || // FairPlay
    lower.includes('com.apple.streamingkeydelivery') ||
    /method\s*=\s*sample-aes/i.test(text)
  ) {
    return true;
  }
  return false;
}

export function classifyPlaybackFailure(input: {
  mediaErrorCode?: number | null;
  httpStatus?: number | null;
  isDrmEncrypted?: boolean;
  initFailed?: boolean;
  reason?: string | null;
}): PlaybackDiagnostic {
  if (input.isDrmEncrypted || (input.reason && /drm|widevine|fairplay|playready|encrypted/i.test(input.reason))) {
    return {
      code: 'DRM_UNSUPPORTED',
      message: 'DRM-protected content unsupported.',
      detail: 'Protected EME/Widevine/FairPlay streams cannot be decrypted inside this isolated browser session.',
    };
  }

  if (input.httpStatus === 401 || input.httpStatus === 403 || (input.reason && /auth|login|sign in|401|403/i.test(input.reason))) {
    return {
      code: 'AUTH_REQUIRED',
      message: 'Authentication required.',
      detail: 'The upstream media host requires account credentials or a signed cookie session.',
    };
  }

  if (input.httpStatus === 404 || input.httpStatus === 410) {
    return {
      code: 'RESOURCE_UNAVAILABLE',
      message: 'Media resource unavailable.',
      detail: `Upstream host returned HTTP ${input.httpStatus}.`,
    };
  }

  if (input.mediaErrorCode === 2 || (input.httpStatus && input.httpStatus >= 500) || (input.reason && /network|timeout|offline|failed to fetch/i.test(input.reason))) {
    return {
      code: 'NETWORK_FAILED',
      message: 'Network connection failed.',
      detail: input.reason || 'Upstream media stream closed or timed out during transfer.',
    };
  }

  if (input.mediaErrorCode === 3 || input.mediaErrorCode === 4) {
    return {
      code: 'UNSUPPORTED_FORMAT',
      message: 'Unsupported media format.',
      detail: 'The container or video/audio codec is not supported by this browser runtime.',
    };
  }

  if (input.initFailed) {
    return {
      code: 'MEDIA_INIT_FAILED',
      message: 'Browser media initialization failed.',
      detail: input.reason || 'Adaptive MSE/HLS/DASH buffer initialization failed.',
    };
  }

  return {
    code: 'UNSUPPORTED_FORMAT',
    message: 'Unsupported media format.',
    detail: input.reason || undefined,
  };
}

export function inspectVideoAudioState(video: {
  muted: boolean;
  volume: number;
  readyState: number;
  currentTime: number;
  mozHasAudio?: boolean;
  webkitAudioDecodedByteCount?: number;
  audioTracks?: { length: number };
}): VideoAudioTelemetry {
  const hasExplicitTracks = typeof video.audioTracks?.length === 'number';
  const hasDecodedBytes = typeof video.webkitAudioDecodedByteCount === 'number';

  if (hasExplicitTracks && video.audioTracks!.length === 0 && video.readyState >= 2) {
    return {
      hasAudioTrack: false,
      isAudible: false,
      statusLabel: 'Remote audio unavailable',
    };
  }

  if (typeof video.mozHasAudio === 'boolean' && !video.mozHasAudio && video.readyState >= 2) {
    return {
      hasAudioTrack: false,
      isAudible: false,
      statusLabel: 'Remote audio unavailable',
    };
  }

  // Only confirm no-audio in Chromium if playback has progressed > 1.0s and zero audio bytes decoded
  if (
    hasDecodedBytes &&
    video.readyState >= 2 &&
    video.currentTime > 1.0 &&
    video.webkitAudioDecodedByteCount === 0 &&
    !hasExplicitTracks
  ) {
    return {
      hasAudioTrack: false,
      isAudible: false,
      statusLabel: 'Remote audio unavailable',
    };
  }

  if (video.muted || video.volume === 0) {
    return {
      hasAudioTrack: true,
      isAudible: false,
      statusLabel: 'Muted (Tap to Unmute)',
    };
  }

  if (video.readyState < 2) {
    return {
      hasAudioTrack: true,
      isAudible: false,
      statusLabel: 'Detecting Audio',
    };
  }

  return {
    hasAudioTrack: true,
    isAudible: true,
    statusLabel: 'Audio Active',
  };
}
