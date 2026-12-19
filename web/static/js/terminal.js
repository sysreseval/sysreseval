// One terminal of the Terminals tab, in a sub-tab or in a floating window over the page
// (terminal_windows.js): an xterm.js terminal (vendored UMD builds loaded by
// project.html as classic scripts: window.Terminal, window.FitAddon) attached to the WebSocket
// {api_base}/terminals/{device} with the subprotocol "sre-term.v1":
//   binary frames   raw bytes both ways (keystrokes to the pty, its output to the terminal)
//   text frames     JSON; sent: {"t": "resize", "cols", "rows"} | {"t": "close"} (the user closed it)
//                   received: {"t": "ready", "session", "device", "clients", "viewers", "cols", "rows", "joined"}
//                             | {"t": "size", "cols", "rows"} | {"t": "exit", "code"} | {"t": "error", "message"}
// A session is shared: `join` attaches to a live session (its id) instead of opening a new one,
// `private` opens one the student does not see (instructors).  After a disconnection, Reconnect
// joins the same session again while another viewer keeps it alive.  `readonly` (a spectator of
// a presentation) only watches: nothing is sent, the terminal renders the grid of the pty as the
// `ready` and `size` frames give it, with the largest font that fits the box.  `links` lets the
// OSC 8 hyperlinks of the output be opened (the owner's page only, see linkHandler()).
//
// Copy and paste: ⌘C / ⌘V on a Mac (the browser's copy and paste events, which xterm.js
// answers), Ctrl+Shift+C / Ctrl+Shift+V elsewhere, and Ctrl+C / Ctrl+V when the user chose
// them (terminal_keys.js decides, handleClipboardKey() applies).  Ctrl+Insert / Shift+Insert
// and the Copy / Paste entries of the browser's right-click menu work without the page: xterm.js
// leaves those keys to the browser and answers its events.

import {wsUrl, withQuery} from './api.js';
import {el, toast} from './ui.js';
import {_, format} from './i18n.js';
import {clipboardKey, isApple, COPY, COPY_CLEAR, PASTE, PASTE_READ} from './terminal_keys.js';

const SUBPROTOCOL = 'sre-term.v1';
const APPLE = isApple(window.navigator.platform);
const MIN_FONT_SIZE = 6;     // px: below that a read-only grid is clipped rather than shrunk

// The two colour schemes of the terminals of the Qt GUI.  The user's setting (settings.js
// terminal_colors) names one, or says that the terminals follow the theme of the page:
// settings.terminalScheme().
export const THEMES = {
  black_on_white: {background: '#ffffff', foreground: '#000000', cursor: '#000000',
                   cursorAccent: '#ffffff', selectionBackground: '#b4d5fe'},
  white_on_black: {background: '#000000', foreground: '#ffffff', cursor: '#ffffff',
                   cursorAccent: '#000000', selectionBackground: '#4a6a8a'},
};
// The selection colour of a read-only terminal, never focused: the presenter's selection, which
// pointer.js applies there, in the presentation colour (lavender).
const PRESENTER_SELECTION = {black_on_white: '#d1c4e9', white_on_black: '#5e35b1'};

function themeFor(scheme, readonly) {
  return readonly ? {...THEMES[scheme], selectionInactiveBackground: PRESENTER_SELECTION[scheme]} : THEMES[scheme];
}

// The texts of the close codes of the agent and the portal.
function closeMessage(code) {
  switch (code) {
    case 4401: return _('Not logged in.');
    case 4403: return _('Connection to this device is not allowed.');
    case 4404: return _('The project is gone.');
    case 4409: return _('Too many terminals are open.');
    case 4410: return _('This connection fell behind the terminal output.');
    case 4413: return _('This project is no longer shared with you.');
    case 4502: return _('The host does not answer.');
    default: return '';
  }
}

// The key that copies the selection whatever the user's choices, as a message names it.
function copyKeyName() {
  return APPLE ? '⌘C' : _('Ctrl+Shift+C');
}

// Whether the browser no longer counts the page as just used (no key nor mouse button pressed
// in the last seconds): a write of the clipboard would then be refused, or asked to the user as
// a permission of the site.  A browser that does not tell (no navigator.userActivation) is asked
// to copy: it answers by itself.
function lateForACopy() {
  const activation = window.navigator.userActivation;
  return !!activation && activation.isActive === false;
}

// A page served without TLS has no navigator.clipboard: the text is put in a field of its own,
// selected, and the browser's copy command copies it.  (The command alone would not do: with
// nothing selected in the focused field, the textarea of xterm.js, a browser may refuse it
// without sending the copy event that xterm.js answers.)  The field takes the keyboard focus:
// the caller gives it back.  Whether the browser ran the command.
function copyByCommand(text) {
  const field = document.createElement('textarea');
  field.value = text;
  field.setAttribute('aria-hidden', 'true');
  field.style.position = 'fixed';
  field.style.left = '-9999px';
  field.style.top = '0';
  document.body.append(field);
  field.select();
  let copied = false;
  try {
    copied = document.execCommand('copy') !== false;
  } catch (e) {
    // refused: nothing more to try
  }
  field.remove();
  return copied;
}

export class TerminalSession {
  // The OSC 8 hyperlinks of the output (ESC ] 8 ; ; URL ESC \): xterm.js would confirm then
  // open them on every page.  The output comes from the containers of the project, i.e. from
  // the student: a link is navigable on the owner's page only (links), http(s) only, after a
  // confirm naming the target; elsewhere (a helping instructor, a spectator) it is inert, the
  // target shown as the tooltip of the box while the pointer is on the link.
  linkHandler(links) {
    const container = this.container;
    return {
      allowNonHttpProtocols: false,
      hover(event, uri) {
        container.title = uri;
      },
      leave() {
        container.title = '';
      },
      activate(event, uri) {
        if (!links || !/^https?:\/\//i.test(uri)) {
          return;
        }
        if (window.confirm(_('Open this link in a new tab?') + '\n\n' + uri)) {
          window.open(uri, '_blank', 'noopener,noreferrer');
        }
      },
    };
  }

  // container: a .terminal-box element; path: {api_base}/terminals/{device} (+ query);
  // join: the id of a live session to attach to; private: a new session hidden from the student;
  // onReady(info): the ready frame (the session id, the number of viewers); onConnect(): a
  // connection starts (the first one, a Reconnect); readonly: a spectator (join required):
  // nothing sent, the grid of the pty rendered; links: the OSC 8 hyperlinks of the output open
  // on a click (the owner's page), see linkHandler(); copyKeys(): the keys that copy and paste
  // ('shift' or 'plain', terminal_keys.js) and copyOnSelect(): whether a selection made with
  // the mouse is copied at once, both asked at each use so that a change of the user's
  // settings reaches the terminals already open
  constructor(container, path, {fontSize, scheme, join = null, private: priv = false, onReady = null,
                                onConnect = null, readonly = false, links = false,
                                copyKeys = () => 'shift', copyOnSelect = () => false}) {
    this.path = path;
    this.join = join;
    this.private = priv;
    this.readonly = readonly;
    this.copyKeys = copyKeys;
    this.copyOnSelect = copyOnSelect;
    this.maxFontSize = fontSize;
    this.onReady = onReady;
    this.onConnect = onConnect;
    this.sessionId = null;
    this.clients = 0;
    this.container = container;
    this.scheme = scheme in THEMES ? scheme : 'black_on_white';
    this.socket = null;
    this.size = {cols: 0, rows: 0};
    this.wrap = el('div', {class: 'xterm-wrap'});
    this.statusText = el('span');
    this.reconnectButton = el('button', {type: 'button', hidden: true}, _('Reconnect'));
    this.reconnectButton.addEventListener('click', () => this.connect());
    this.status = el('div', {class: 'status'}, this.statusText, this.reconnectButton);
    container.classList.add(this.scheme);
    if (readonly) {
      container.classList.add('readonly');
    }
    container.append(this.wrap, this.status);

    this.term = new window.Terminal({
      fontSize,
      fontFamily: 'ui-monospace, Menlo, Consolas, "DejaVu Sans Mono", monospace',
      theme: themeFor(this.scheme, readonly),
      cursorBlink: !readonly,
      disableStdin: readonly,
      scrollback: 5000,
      allowProposedApi: false,
      linkHandler: this.linkHandler(links),
    });
    this.fit = new window.FitAddon.FitAddon();
    this.term.loadAddon(this.fit);
    this.term.open(this.wrap);
    this.encoder = new TextEncoder();
    if (!readonly) {
      this.term.onData((data) => this.send(this.encoder.encode(data)));
      this.term.onBinary((data) => {
        // xterm gives a binary string: one byte per character
        const bytes = new Uint8Array(data.length);
        for (let i = 0; i < data.length; i++) {
          bytes[i] = data.charCodeAt(i) & 0xff;
        }
        this.send(bytes);
      });
    }
    this.term.attachCustomKeyEventHandler((ev) => this.handleClipboardKey(ev));
    // Copy on selection (the user's setting): the text selected with the mouse is copied when
    // the button is released, wherever that is (hence the document).  Never in a read-only
    // terminal: its selection is the presenter's, set by pointer.js, and what a presenter
    // selects is not put into the clipboard of the audience.  A browser lets a page write the
    // clipboard only for a few seconds after the press of a key or of a mouse button (5 s in
    // Chrome and in Firefox, and the release of the button does not count).  For a selection
    // that took longer Firefox refuses the write and Chrome asks the user to let the site see
    // the clipboard: the write is not tried then (lateForACopy()), and the user is told which
    // key copies the selection.
    this.pressed = false;
    this.onMouseUp = null;
    if (!readonly) {
      this.wrap.addEventListener('mousedown', () => {
        this.pressed = true;
      }, true);
      this.onMouseUp = () => {
        if (!this.pressed) {
          return;
        }
        this.pressed = false;
        if (this.copyOnSelect() && this.term.hasSelection()) {
          (lateForACopy() ? Promise.resolve(false) : this.copySelection()).then((copied) => {
            if (!copied) {
              toast(format(_('Selection not copied (the mouse button was held too long for the browser): press {key}.'),
                           {key: copyKeyName()}));
            }
          });
        }
      };
      document.addEventListener('mouseup', this.onMouseUp);
    }
    this.observer = new ResizeObserver(() => this.refit());
    this.observer.observe(this.wrap);
  }

  // A key of the terminal that copies or pastes (terminal_keys.js): false when it is taken, so
  // that xterm.js sends nothing to the pty for it.  xterm.js does not cancel the event then:
  // the browser's own action for the key runs unless it is cancelled here.
  handleClipboardKey(ev) {
    const action = clipboardKey(ev, {apple: APPLE, keys: this.copyKeys(), selection: this.term.hasSelection(),
                                     readonly: this.readonly});
    if (action === COPY || action === COPY_CLEAR) {
      // cancelled even with nothing selected: Ctrl+Shift+C is "inspect element" in the browser
      ev.preventDefault();
      if (this.term.hasSelection()) {
        this.copySelection().then((copied) => {
          if (!copied) {
            toast(_('The browser refused to copy the selection.'), {error: true});
          }
        });
        if (action === COPY_CLEAR) {
          this.term.clearSelection();     // the next Ctrl+C interrupts
        }
      }
      return false;
    }
    if (action === PASTE) {
      // not cancelled: the browser's own paste for this key sends the paste event xterm.js
      // handles (once, and with no permission asked to read the clipboard)
      return false;
    }
    if (action === PASTE_READ) {
      ev.preventDefault();
      if (navigator.clipboard && navigator.clipboard.readText) {
        navigator.clipboard.readText().then((text) => this.term.paste(text)).catch(() => {});
      }
      return false;
    }
    return true;
  }

  // The selection of the terminal into the clipboard: a promise of whether the browser took it.
  copySelection() {
    const text = this.term.getSelection();
    if (!text) {
      return Promise.resolve(true);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).then(() => true, () => false);
    }
    const copied = copyByCommand(text);
    this.term.focus();
    return Promise.resolve(copied);
  }

  // Fit the terminal to its box and tell the pty when the size changed (read-only: the grid is
  // the pty's, the font is fitted instead).
  refit() {
    if (this.readonly) {
      this.fitFont();
      return;
    }
    if (!this.wrap.isConnected || this.wrap.clientWidth === 0 || this.wrap.clientHeight === 0) {
      return;
    }
    try {
      this.fit.fit();
    } catch (e) {
      return;
    }
    const cols = this.term.cols;
    const rows = this.term.rows;
    if (cols !== this.size.cols || rows !== this.size.rows) {
      this.size = {cols, rows};
      if (this.socket && this.socket.readyState === WebSocket.OPEN) {
        this.socket.send(JSON.stringify({t: 'resize', cols, rows}));
      }
    }
  }

  // Read-only: the size of the pty, as the ready and size frames give it.
  applySize(cols, rows) {
    cols = Number(cols);
    rows = Number(rows);
    if (!(cols > 0 && rows > 0)) {
      return;
    }
    this.size = {cols, rows};
    this.term.resize(cols, rows);
    this.fitFont();
  }

  // Read-only: the largest font size (up to the one chosen) at which the grid fits the box; the
  // fit addon measures what a size would hold (setting fontSize re-measures the cells at once).
  fitFont() {
    if (!this.wrap.isConnected || this.wrap.clientWidth === 0 || this.wrap.clientHeight === 0 || !this.size.cols) {
      return;
    }
    const fits = (size) => {
      this.term.options.fontSize = size;
      const dims = this.fit.proposeDimensions();
      return Boolean(dims) && dims.cols >= this.size.cols && dims.rows >= this.size.rows;
    };
    let low = MIN_FONT_SIZE;
    let high = Math.max(MIN_FONT_SIZE, this.maxFontSize);
    if (fits(high)) {
      return;
    }
    while (high - low > 1) {
      const middle = Math.floor((low + high) / 2);
      if (fits(middle)) {
        low = middle;
      } else {
        high = middle;
      }
    }
    this.term.options.fontSize = low;    // the grid is clipped when even that does not fit
  }

  send(bytes) {
    if (this.socket && this.socket.readyState === WebSocket.OPEN) {
      this.socket.send(bytes);
    }
  }

  setStatus(text, {error = false} = {}) {
    this.statusText.textContent = text;
    this.status.classList.toggle('error', error);
  }

  // A new session is being opened: the socket is there, the ready frame, which names the
  // session, has not come (never a join: its session is known).
  opening() {
    return Boolean(this.socket) && !this.sessionId && !this.join;
  }

  connect() {
    this.reconnectButton.hidden = true;
    if (this.onConnect) {
      this.onConnect();
    }
    this.refit();
    if (this.size.cols && this.term.buffer.active.length > 1) {
      this.term.write('\r\n');
    }
    this.setStatus(_('Connecting…'));
    const query = this.readonly
      ? {join: this.join || undefined}
      : {cols: this.size.cols || 80, rows: this.size.rows || 24,
         join: this.join || undefined, private: this.private && !this.join ? 1 : undefined};
    const url = wsUrl(withQuery(this.path, query));
    const socket = new WebSocket(url, [SUBPROTOCOL]);
    socket.binaryType = 'arraybuffer';
    this.socket = socket;
    socket.addEventListener('open', () => {
      this.refit();
      // the size the box took while the socket was connecting, which refit() could not send
      // then: the pty must have the size of the terminal (and a spectator's grid is the pty's)
      if (!this.readonly && this.size.cols > 0 && (this.size.cols !== query.cols || this.size.rows !== query.rows)) {
        socket.send(JSON.stringify({t: 'resize', cols: this.size.cols, rows: this.size.rows}));
      }
      if (!this.readonly) {
        this.term.focus();
      }
    });
    socket.addEventListener('message', (ev) => {
      if (ev.data instanceof ArrayBuffer) {
        this.term.write(new Uint8Array(ev.data));
        return;
      }
      let obj;
      try {
        obj = JSON.parse(ev.data);
      } catch (e) {
        return;
      }
      if (obj.t === 'ready') {
        this.sessionId = obj.session || null;
        this.clients = Number(obj.clients) || 1;
        this.setStatus(_('Connected.'));
        if (this.readonly) {
          this.applySize(obj.cols, obj.rows);
        }
        if (this.onReady) {
          this.onReady(obj);
        }
      } else if (obj.t === 'size') {
        if (this.readonly) {
          this.applySize(obj.cols, obj.rows);
        }
      } else if (obj.t === 'exit') {
        const code = obj.code === null || obj.code === undefined ? '?' : obj.code;
        this.setStatus(format(_('Disconnected (exit code {code}).'), {code}));
      } else if (obj.t === 'error') {
        this.setStatus(obj.message || _('Error'), {error: true});
      }
    });
    socket.addEventListener('close', (ev) => {
      if (this.socket !== socket) {
        return;
      }
      this.socket = null;
      let message = closeMessage(ev.code) || (ev.reason ? ev.reason : '');
      if (ev.code === 4404 && this.join) {
        message = _('This terminal is closed.');
        this.join = null;                      // Reconnect opens a new one
      } else if (this.sessionId && ev.code !== 4403) {
        this.join = this.sessionId;            // Reconnect joins the same session while it lives
      }
      if (message) {
        this.setStatus(message, {error: ev.code !== 1000});
      } else if (!this.statusText.textContent.startsWith(_('Disconnected'))) {
        this.setStatus(_('Disconnected.'));
      }
      this.reconnectButton.hidden = false;
    });
  }

  focus() {
    this.term.focus();
  }

  // The box was moved in the DOM (a sub-tab to a floating window, or back): measured and drawn
  // again, the keyboard focus back in the terminal.
  moved() {
    this.refit();
    this.term.refresh(0, this.term.rows - 1);
    if (!this.readonly) {
      this.term.focus();
    }
  }

  setFontSize(size) {
    if (this.readonly) {
      this.maxFontSize = size;     // a cap: the grid of the pty decides
      this.fitFont();
      return;
    }
    this.term.options.fontSize = size;
    this.refit();
  }

  setScheme(scheme) {
    if (!(scheme in THEMES)) {
      return;
    }
    this.container.classList.remove(this.scheme);
    this.scheme = scheme;
    this.container.classList.add(scheme);
    this.term.options.theme = themeFor(scheme, this.readonly);
  }

  // The page leaves (pagehide: another page, a reload, the tab closed): the socket is closed, the
  // terminal kept.  The browser keeps a page it navigated away from in its back/forward cache
  // with its sockets open, so the agent would go on seeing the user in the terminal: closed
  // here, the session lingers on the agent instead, and rejoin() takes it again when the page
  // comes back from the cache (pageshow).
  disconnect() {
    if (this.socket) {
      const socket = this.socket;
      this.socket = null;
      socket.close();
    }
  }

  // Back from the back/forward cache: the same session joined again (it lingers on the agent
  // while a browser may come back), the screen drawn again from the replay.
  rejoin() {
    if (this.socket || !this.sessionId) {
      return;
    }
    this.join = this.sessionId;
    this.term.reset();
    this.connect();
  }

  // end: the user closed the terminal (the × of its sub-tab or window): the agent is told, so
  // that the session ends at once when nobody else types in it, instead of being kept for a
  // browser to come back to it (a page left, reloaded or cut).
  close({end = false} = {}) {
    this.observer.disconnect();
    if (this.onMouseUp) {
      document.removeEventListener('mouseup', this.onMouseUp);
      this.onMouseUp = null;
    }
    if (this.socket) {
      const socket = this.socket;
      this.socket = null;
      if (end && !this.readonly && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({t: 'close'}));
      }
      socket.close();
    }
    this.term.dispose();
  }
}
