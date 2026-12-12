/* A small Markdown renderer for the documents an app package provides (its guide and changelog): headings,
   paragraphs, lists, block quotes, tables, rules, code blocks, inline code, emphasis and http(s) links. It builds
   nodes with createElement and textContent only: HTML in a document stays text, images become links, and a link
   that is not http(s) (relative, javascript:, data: …) keeps only its text. */
window.woowMarkdown = (() => {
  'use strict';
  const MAX_DEPTH = 6;
  const FENCE = /^ {0,3}(`{3,}|~{3,})/;
  // The patterns avoid two adjacent repeats that can both take blanks (\s*\s*, \s+.*?\s*$; "." stops at U+2028):
  // a long run of spaces must not make one line cost quadratic time. Closing "#"s and trailing punctuation are
  // trimmed in code for the same reason.
  const HEADING = /^ {0,3}(#{1,6})(?:[ \t]+([\s\S]*))?$/;
  const RULE = /^ {0,3}([-*_])(?:\s*\1){2,}\s*$/;
  const QUOTE = /^ {0,3}>\s?/;
  const ITEM = /^(\s*)([-*+]|\d{1,9}[.)])(?:\s+([\s\S]*))?$/;
  const TABLE_RULE = /^[ \t]*(?:\|[ \t]*)?:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*(?:\|[ \t]*)?$/;
  const ESCAPABLE = '\\`*_{}[]()#+-.!<>|~';
  // A line that starts with an HTML tag, comment, declaration or processing instruction starts a raw HTML block (for
  // example a README's centred <p align="center"><img …></p> header). It is never shown, neither as markup nor as
  // text: <script>, <pre>, <style> and <textarea> blocks run to their closing tag, every other one to a blank line.
  // HTML inside a paragraph stays visible as plain text.
  const HTML_START = /^ {0,3}<(?:(\/?)([A-Za-z][A-Za-z0-9-]*)(?=[\s/>]|$)|!--|![A-Za-z]|!\[CDATA\[|\?)/;
  const HTML_RAW = /^(?:script|pre|style|textarea)$/i;

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  }

  function safeUrl(target) {
    try {
      const url = new URL(target);
      return url.protocol === 'http:' || url.protocol === 'https:' ? url.href : '';
    } catch {
      return '';  // relative or invalid: no link
    }
  }

  function link(href, parent) {
    const a = el('a');
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    parent.append(a);
    return a;
  }

  const indentOf = line => line.match(/^\s*/)[0].length;
  const wordChar = ch => Boolean(ch) && /[\p{L}\p{N}]/u.test(ch);

  // Where each "[" and "(" of a text closes (nesting and backslash escapes counted), found in one pass so that a
  // document full of unmatched brackets stays linear.
  function pairs(text) {
    const close = new Map(), open = { '[': [], '(': [] };
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (ch === '\\') i++;
      else if (ch === '[' || ch === '(') open[ch].push(i);
      else if (ch === ']' || ch === ')') {
        const start = open[ch === ']' ? '[' : '('].pop();
        if (start !== undefined) close.set(start, i);
      }
    }
    return close;
  }

  // In order, the positions where each emphasis mark ("*", "**", "_", "__") can close: not after a blank, "_" not
  // inside a word, and a single mark not half of a double one. One pass, for the same reason as pairs().
  function closers(text) {
    const found = { '*': [], '**': [], '_': [], '__': [] };
    for (let end = 1; end < text.length; end++) {
      const ch = text[end];
      if ((ch !== '*' && ch !== '_') || /\s/.test(text[end - 1])) continue;
      if (text[end + 1] !== ch && !(ch === '_' && wordChar(text[end + 1]))) found[ch].push(end);
      if (text[end + 1] === ch && !(ch === '_' && wordChar(text[end + 2]))) found[ch + ch].push(end);
    }
    return found;
  }

  function inline(text, parent, depth = 0) {
    let buffer = '', close = null, marks = null;
    const next = { '*': 0, '**': 0, '_': 0, '__': 0 };
    const flush = () => { if (buffer) parent.append(document.createTextNode(buffer)); buffer = ''; };
    for (let i = 0; i < text.length;) {
      const ch = text[i], rest = text.slice(i);
      if (ch === '\\' && ESCAPABLE.includes(text[i + 1] || ' ')) { buffer += text[i + 1]; i += 2; continue; }
      if (ch === '`') {
        const fence = rest.match(/^`+/)[0], end = text.indexOf(fence, i + fence.length);
        if (end > -1) {
          flush();
          parent.append(el('code', text.slice(i + fence.length, end).replace(/^ (.*) $/, '$1')));
          i = end + fence.length;
          continue;
        }
        buffer += fence; i += fence.length; continue;
      }
      if ((ch === '[' || (ch === '!' && text[i + 1] === '[')) && depth < MAX_DEPTH) {
        if (!close) close = pairs(text);
        const open = ch === '!' ? i + 1 : i, shut = close.has(open) ? close.get(open) : -1;
        const end = shut > -1 && text[shut + 1] === '(' && close.has(shut + 1) ? close.get(shut + 1) : -1;
        if (end > -1) {
          const label = text.slice(open + 1, shut), target = text.slice(shut + 2, end).trim().split(/\s+/)[0] || '';
          const href = safeUrl(target.replace(/^<(.*)>$/, '$1'));
          flush();
          if (ch === '!') {  // an image: never loaded; its description, linked when the address is http(s)
            const caption = '圖片：' + (label || target);
            if (href) link(href, parent).textContent = caption; else parent.append(document.createTextNode(caption));
          } else {
            inline(label, href ? link(href, parent) : parent, depth + 1);
          }
          i = end + 1;
          continue;
        }
      }
      if (ch === '<') {
        const auto = rest.match(/^<(https?:\/\/[^\s<>]+)>/i);
        if (auto && safeUrl(auto[1])) { flush(); link(safeUrl(auto[1]), parent).textContent = auto[1]; i += auto[0].length; continue; }
      }
      if ((ch === 'h' || ch === 'H') && !wordChar(text[i - 1])) {
        const bare = rest.match(/^https?:\/\/[^\s<>"'`]+/i);
        if (bare) {
          let cut = bare[0].length;
          while (cut > 0 && '.,;:!?)]'.includes(bare[0][cut - 1])) cut--;
          const url = bare[0].slice(0, cut);
          if (safeUrl(url)) { flush(); link(safeUrl(url), parent).textContent = url; i += url.length; continue; }
        }
      }
      if ((ch === '*' || ch === '_') && depth < MAX_DEPTH) {
        const double = text[i + 1] === ch, mark = double ? ch + ch : ch;
        const before = text[i - 1], after = text[i + mark.length];
        // "_" only at word edges (snake_case and ENV_NAMES stay as they are); never before a blank.
        if (after && !/\s/.test(after) && (ch === '*' || !wordChar(before))) {
          if (!marks) marks = closers(text);
          const found = marks[mark];
          while (next[mark] < found.length && found[next[mark]] < i + mark.length) next[mark]++;
          const end = next[mark] < found.length ? found[next[mark]] : -1;
          if (end > -1) {
            flush();
            const node = el(double ? 'strong' : 'em');
            inline(text.slice(i + mark.length, end), node, depth + 1);
            parent.append(node);
            i = end + mark.length;
            continue;
          }
        }
        buffer += mark; i += mark.length; continue;
      }
      buffer += ch; i++;
    }
    flush();
  }

  function cells(line) {
    let row = line.trim();
    if (row.startsWith('|')) row = row.slice(1);
    if (row.endsWith('|') && !row.endsWith('\\|')) row = row.slice(0, -1);
    const out = [];
    let cell = '';
    for (let i = 0; i < row.length; i++) {
      if (row[i] === '\\' && row[i + 1] === '|') { cell += '|'; i++; continue; }
      if (row[i] === '|') { out.push(cell.trim()); cell = ''; continue; }
      cell += row[i];
    }
    out.push(cell.trim());
    return out;
  }

  const isTable = (lines, i) => lines[i].includes('|') && i + 1 < lines.length && lines[i + 1].includes('-') &&
    TABLE_RULE.test(lines[i + 1]) && (lines[i + 1].includes('|') || cells(lines[i]).length === 1);

  function startsBlock(lines, i) {
    const line = lines[i];
    return FENCE.test(line) || HTML_START.test(line) || HEADING.test(line) || RULE.test(line) || QUOTE.test(line) ||
      ITEM.test(line) || isTable(lines, i);
  }

  function table(lines, i, parent, depth) {
    const head = cells(lines[i]), aligns = cells(lines[i + 1]).map(c => c.startsWith(':') && c.endsWith(':') ? 'center'
      : c.endsWith(':') ? 'right' : '');
    const wrap = el('div', undefined, 'table-wrap'), node = el('table'), thead = el('thead'), body = el('tbody');
    // A row has the cells it lists (at most as many as the header): short rows are not padded, so a wide header
    // over many short rows cannot multiply the work.
    const row = (values, tag) => {
      const tr = el('tr');
      for (let n = 0; n < Math.min(values.length, head.length); n++) {
        const cell = el(tag);
        if (aligns[n]) cell.className = `align-${aligns[n]}`;
        inline(values[n], cell, depth + 1);
        tr.append(cell);
      }
      return tr;
    };
    thead.append(row(head, 'th'));
    for (i += 2; i < lines.length && lines[i].trim() && lines[i].includes('|'); i++) body.append(row(cells(lines[i]), 'td'));
    node.append(thead, body);
    wrap.append(node);
    parent.append(wrap);
    return i;
  }

  function list(lines, i, parent, depth) {
    const first = lines[i].match(ITEM), indent = first[1].length, ordered = /\d/.test(first[2]);
    const node = el(ordered ? 'ol' : 'ul');
    if (ordered && parseInt(first[2], 10) !== 1) node.start = parseInt(first[2], 10);
    parent.append(node);
    let body = null;
    const finish = () => { if (body) item(node, body, depth); };
    while (i < lines.length) {
      const line = lines[i], m = line.match(ITEM);
      if (m && m[1].length === indent && !RULE.test(line)) {
        if (/\d/.test(m[2]) !== ordered) break;  // another kind of list starts here
        finish();
        body = [m[3] || ''];
        i++;
        continue;
      }
      if (m && m[1].length < indent) break;
      if (!line.trim()) {  // blank lines belong to the item when an indented line follows them
        let next = i + 1;
        while (next < lines.length && !lines[next].trim()) next++;
        if (next < lines.length && indentOf(lines[next]) > indent) { for (; i < next; i++) body.push(''); continue; }
        break;
      }
      if (indentOf(line) > indent) { body.push(line.slice(Math.min(indentOf(line), indent + 2))); i++; continue; }
      if (!startsBlock(lines, i)) { body.push(line.trim()); i++; continue; }  // a lazy continuation line
      break;
    }
    finish();
    return i;
  }

  function item(node, body, depth) {
    const li = el('li');
    node.append(li);
    const task = body[0].match(/^\[([ xX])\]\s+([\s\S]*)$/);
    if (task) {
      li.className = 'task';
      li.append(el('span', task[1] === ' ' ? '☐ ' : '☑ ', 'task-box'));
      body[0] = task[2];
    }
    const nested = body.slice(1).some(line => !line.trim() || startsBlock([line], 0) || /^\s{2,}/.test(line));
    if (!nested || depth >= MAX_DEPTH) inline(body.map(line => line.trim()).filter(Boolean).join(' '), li, depth);
    else blocks(body, li, depth + 1);
  }

  function blocks(lines, parent, depth) {
    for (let i = 0; i < lines.length;) {
      const line = lines[i];
      if (!line.trim()) { i++; continue; }
      const fence = line.match(FENCE);
      if (fence) {
        const mark = fence[1], code = [];
        for (i++; i < lines.length && !lines[i].trim().startsWith(mark); i++) code.push(lines[i]);
        i++;
        const pre = el('pre', undefined, 'code-block');
        pre.append(el('code', code.join('\n')));
        parent.append(pre);
        continue;
      }
      const html = line.match(HTML_START);
      if (html) {
        if (!html[1] && html[2] && HTML_RAW.test(html[2])) {
          const end = `</${html[2].toLowerCase()}>`;
          while (i < lines.length && !lines[i].toLowerCase().includes(end)) i++;
          i++;
        } else {
          for (i++; i < lines.length && lines[i].trim(); i++);
        }
        continue;
      }
      const heading = line.match(HEADING);
      if (heading) {
        const h = el(`h${Math.min(6, heading[1].length + 2)}`);
        inline(headingText(heading[2] || ''), h, depth);
        parent.append(h);
        i++;
        continue;
      }
      if (RULE.test(line)) { parent.append(el('hr')); i++; continue; }
      if (isTable(lines, i)) { i = table(lines, i, parent, depth); continue; }
      if (QUOTE.test(line)) {
        const inner = [];
        for (; i < lines.length && QUOTE.test(lines[i]); i++) inner.push(lines[i].replace(QUOTE, ''));
        const quote = el('blockquote');
        if (depth < MAX_DEPTH) blocks(inner, quote, depth + 1); else inline(inner.join(' '), quote, depth);
        parent.append(quote);
        continue;
      }
      if (ITEM.test(line)) {
        i = list(lines, i, parent, depth);
        continue;
      }
      if (/^( {4}|\t)/.test(line) && parent.nodeName !== 'LI') {
        const code = [];
        for (; i < lines.length && (/^( {4}|\t)/.test(lines[i]) || !lines[i].trim()); i++) code.push(lines[i].replace(/^( {4}|\t)/, ''));
        while (code.length && !code[code.length - 1].trim()) code.pop();
        const pre = el('pre', undefined, 'code-block');
        pre.append(el('code', code.join('\n')));
        parent.append(pre);
        continue;
      }
      const text = [line.trim()];
      for (i++; i < lines.length && lines[i].trim() && !startsBlock(lines, i); i++) text.push(lines[i].trim());
      const p = el('p');
      inline(text.join(' '), p, depth);
      parent.append(p);
    }
  }

  // A heading's text without its optional closing sequence of "#" ("## Title ##").
  function headingText(raw) {
    const text = raw.trim();
    let end = text.length;
    while (end > 0 && text[end - 1] === '#') end--;
    return end === 0 ? '' : /\s/.test(text[end - 1]) ? text.slice(0, end).trim() : text;
  }

  // HTML comments (<!-- … -->) removed in one pass; an unclosed one stays as text.
  function withoutComments(text) {
    let out = '', from = 0;
    for (;;) {
      const start = text.indexOf('<!--', from), end = start < 0 ? -1 : text.indexOf('-->', start + 4);
      if (end < 0) return out + text.slice(from);
      out += text.slice(from, start);
      from = end + 3;
    }
  }

  /** A DocumentFragment of the Markdown text; HTML comments are dropped, any other HTML stays text. */
  function render(markdown) {
    const fragment = document.createDocumentFragment();
    const text = withoutComments(String(markdown ?? '').replace(/\r\n?/g, '\n'));
    blocks(text.split('\n'), fragment, 0);
    return fragment;
  }

  return { render, safeUrl };
})();
