import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseBingHtmlResults,
  parseDuckDuckGoHtmlResults,
} from '../../services/search/searchService.ts';

test('parseDuckDuckGoHtmlResults unwraps uddg redirect links and snippets', () => {
  const html = `
    <div class="result">
      <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.org%2Fwatch&rut=123">Example Video Portal</a>
      <a class="result__snippet">Watch public domain clips &amp; tutorials online.</a>
    </div>
    <div class="result">
      <a class="result__a" href="https://vimeo.com/76979871">Vimeo Showcase</a>
      <a class="result__snippet">Curated independent filmmaking.</a>
    </div>
  `;

  const parsed = parseDuckDuckGoHtmlResults(html, 'general');
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].url, 'https://example.org/watch');
  assert.equal(parsed[0].title, 'Example Video Portal');
  assert.equal(parsed[0].displayDomain, 'example.org');
  assert.equal(parsed[0].snippet, 'Watch public domain clips & tutorials online.');
  assert.equal(parsed[1].url, 'https://vimeo.com/76979871');
});

test('parseDuckDuckGoHtmlResults falls back to Lite result-link markup', () => {
  const liteHtml = `
    <table>
      <tr><td><a rel="nofollow" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdeveloper.mozilla.org%2Fen-US%2F" class="result-link">MDN Web Docs</a></td></tr>
    </table>
  `;

  const parsed = parseDuckDuckGoHtmlResults(liteHtml, 'technology');
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].url, 'https://developer.mozilla.org/en-US/');
  assert.equal(parsed[0].engineSource, 'DuckDuckGo Lite');
});

test('parseBingHtmlResults extracts organic b_algo items', () => {
  const bingHtml = `
    <ol id="b_results">
      <li class="b_algo">
        <h2><a href="https://archive.org/details/movies">Internet Archive Feature Films</a></h2>
        <div class="b_caption"><p>Thousands of public domain films and live streams.</p></div>
      </li>
    </ol>
  `;

  const parsed = parseBingHtmlResults(bingHtml, 'general');
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].url, 'https://archive.org/details/movies');
  assert.equal(parsed[0].title, 'Internet Archive Feature Films');
  assert.equal(parsed[0].displayDomain, 'archive.org');
  assert.equal(parsed[0].snippet, 'Thousands of public domain films and live streams.');
});
