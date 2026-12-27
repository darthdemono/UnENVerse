// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
/**
 * The only part of the extension that talks to the local UnENVerse host. No network request, no
 * storage of anything typed or filled. The host answers requests in the order they were sent, so
 * replies are matched by position.
 *
 * The rule that matters: the origin of a page always comes from the browser (the tab, or the
 * sender of a message), never from anything a script in the page said.
 */
(function (root) {
  'use strict';

  var HOST = 'io.unenverse.guard';
  var api = typeof browser !== 'undefined' ? browser : chrome;
  var port = null;
  var pending = [];

  function offline(why) {
    return { ok: false, error: 'offline', message: String(why) };
  }

  function connect() {
    port = api.runtime.connectNative(HOST);
    port.onMessage.addListener(function (message) {
      var waiting = pending.shift();
      if (waiting) waiting(message);
    });
    port.onDisconnect.addListener(function () {
      var why = (api.runtime.lastError && api.runtime.lastError.message) || 'the host closed';
      port = null;
      var queue = pending;
      pending = [];
      queue.forEach(function (waiting) {
        waiting(offline(why));
      });
    });
  }

  function ask(message) {
    return new Promise(function (resolve) {
      try {
        if (!port) connect();
        pending.push(resolve);
        port.postMessage(message);
      } catch (e) {
        pending.pop();
        port = null;
        resolve(offline(e));
      }
    });
  }

  api.runtime.onMessage.addListener(function (message, sender, sendResponse) {
    // Only this extension's own content script may ask.
    if (sender.id !== api.runtime.id) return false;
    if (!message || message.type !== 'unv-guard-check' || typeof message.text !== 'string')
      return false;
    ask({ op: 'check', text: message.text }).then(sendResponse);
    return true;
  });

  // ── Password manager ──────────────────────────────────────────────────────

  var KEEP_MS = 5 * 60 * 1000;
  /** Per tab: the last scan (descriptions, never values). */
  var scans = new Map();
  /** Per tab: what was typed and is waiting for a yes, oldest first. Memory only. */
  var drafts = new Map();
  /** Per tab: the name entered on the first step of a two-step login. */
  var names = new Map();

  function originOf(url) {
    var u = new URL(url);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.origin : null;
  }

  function activeTab() {
    return api.tabs.query({ active: true, currentWindow: true }).then(function (tabs) {
      var tab = tabs[0];
      var origin = tab && tab.url && originOf(tab.url);
      if (!origin) throw new Error('This is not a web page');
      return { id: tab.id, origin: origin };
    });
  }

  function inPage(tabId, func, args) {
    return api.scripting
      .executeScript({ target: { tabId: tabId }, files: ['page.js'] })
      .then(function () {
        return api.scripting.executeScript({
          target: { tabId: tabId },
          func: func,
          args: args || [],
        });
      })
      .then(function (results) {
        return results[0].result;
      });
  }

  function scanTab() {
    return activeTab().then(function (tab) {
      return inPage(tab.id, function () {
        return globalThis.UnvPage.scan(document);
      }).then(function (fields) {
        return ask({ op: 'classify', origin: tab.origin, fields: fields }).then(function (answer) {
          if (!answer.ok) return answer;
          // The host answers per field id; keep the page's description beside it.
          var merged = fields.map(function (f) {
            var found = answer.fields.filter(function (a) {
              return a.fid === f.fid;
            })[0];
            return Object.assign({ kind: 'none', candidates: [] }, f, found);
          });
          scans.set(tab.id, { origin: tab.origin, fields: merged });
          return {
            ok: true,
            origin: tab.origin,
            lookalike_of: answer.lookalike_of,
            vault: answer.vault,
            fields: merged,
          };
        });
      });
    });
  }

  function put(tabId, fieldId, value, origin) {
    return inPage(
      tabId,
      function (id, v, o) {
        return globalThis.UnvPage.fill(id, v, o);
      },
      [fieldId, value, origin],
    );
  }

  /** Asks the host for one value and writes it into one field. The popup never sees it. */
  function fillOne(tab, scan, request) {
    return ask({
      op: 'fill',
      origin: tab.origin,
      id: request.id,
      want: request.want,
      field: request.field,
      confirmed: request.confirmed === true,
    }).then(function (answer) {
      if (!answer.ok || answer.confirm) return answer;
      if (!answer.value) return { ok: true };
      return put(tab.id, request.fid, answer.value, scan.origin).then(function (done) {
        return done ? { ok: true } : { ok: false, message: 'The field is gone or hidden' };
      });
    });
  }

  /** Fills one account: the password (or code) first, since that is what may need a yes. */
  function fill(message) {
    return activeTab().then(function (tab) {
      var scan = scans.get(tab.id);
      var target =
        scan &&
        scan.origin === tab.origin &&
        scan.fields.filter(function (f) {
          return f.fid === message.fid;
        })[0];
      if (!target) return { ok: false, message: 'The page changed. Open the popup again.' };
      var base = { id: message.id, field: target, confirmed: message.confirmed };
      if (target.type === 'username') {
        var who = target.email ? 'email' : 'username';
        return fillOne(tab, scan, Object.assign({ want: who, fid: target.fid }, base));
      }
      var want = target.type === 'otp' ? 'otp' : 'password';
      return fillOne(tab, scan, Object.assign({ want: want, fid: target.fid }, base)).then(
        function (first) {
          if (!first.ok || first.confirm || !target.user) return first;
          // Asked with the password field's description: that is the field that was classified.
          var name = target.userEmail ? 'email' : 'username';
          return fillOne(tab, scan, Object.assign({ want: name, fid: target.user }, base));
        },
      );
    });
  }

  function badge(tabId, text) {
    api.action.setBadgeBackgroundColor({ tabId: tabId, color: '#b3261e' });
    api.action.setBadgeText({ tabId: tabId, text: text });
  }

  function drop(tabId) {
    drafts.delete(tabId);
    badge(tabId, '');
  }

  function waiting(tabId) {
    var list = (drafts.get(tabId) || []).filter(function (p) {
      return Date.now() - p.at <= KEEP_MS;
    });
    if (list.length) drafts.set(tabId, list);
    else if (drafts.has(tabId)) drop(tabId);
    return list[0] || null;
  }

  /** Done with the oldest offer; the next one, if any, shows next time. */
  function settle(tabId) {
    var list = drafts.get(tabId) || [];
    list.shift();
    if (!list.length) drop(tabId);
  }

  /** The name from the step before, when this step has none of its own. */
  function earlier(tabId, origin) {
    var seen = names.get(tabId);
    return seen && seen.origin === origin && Date.now() - seen.at <= KEEP_MS ? seen.username : '';
  }

  function capture(message, sender) {
    var origin = originOf(sender.url);
    if (!origin) return Promise.resolve();
    var request = {
      op: 'submitted',
      origin: origin,
      username: String(message.username || '') || earlier(sender.tab.id, origin),
      password: String(message.password || ''),
      new: message.new === true,
      secret: message.secret === true,
      field: message.field,
    };
    return ask(request).then(function (answer) {
      if (!answer.ok || answer.action === 'none') return;
      var tabId = sender.tab.id;
      var list = (drafts.get(tabId) || []).filter(function (p) {
        return p.request.password !== request.password;
      });
      list.push({ request: request, answer: answer, at: Date.now() });
      drafts.set(tabId, list.slice(-5));
      badge(tabId, answer.action === 'danger' ? '!!' : '!');
      setTimeout(function () {
        waiting(tabId);
      }, KEEP_MS + 1000);
    });
  }

  function card() {
    return activeTab().then(function (tab) {
      var p = waiting(tab.id);
      if (!p) return { ok: true, card: null };
      var shown = Object.assign({}, p.answer, {
        origin: p.request.origin,
        username: p.request.username,
      });
      return { ok: true, card: shown };
    });
  }

  function decide(choice) {
    return activeTab().then(function (tab) {
      var p = waiting(tab.id);
      if (!p || choice === 'dismiss') {
        settle(tab.id);
        return { ok: true };
      }
      var r = p.request;
      var message =
        choice === 'share'
          ? { op: 'share', origin: r.origin, id: p.answer.id, field: r.field }
          : {
              op: 'save',
              origin: r.origin,
              username: r.username,
              password: r.password,
              field: r.field,
              id: choice === 'update' || choice === 'totp' ? p.answer.id : undefined,
            };
      return ask(message).then(function (answer) {
        if (answer.ok) settle(tab.id);
        return answer;
      });
    });
  }

  function watch(on) {
    return activeTab().then(function (tab) {
      var id = 'capture-' + tab.origin;
      var pattern = tab.origin.replace(/:\d+$/, '') + '/*';
      return api.scripting.getRegisteredContentScripts({ ids: [id] }).then(function (have) {
        if (on === undefined) return { ok: true, on: have.length > 0 };
        if (!on) {
          return (
            have.length ? api.scripting.unregisterContentScripts({ ids: [id] }) : Promise.resolve()
          ).then(function () {
            return { ok: true, on: false };
          });
        }
        var add = have.length
          ? Promise.resolve()
          : api.scripting.registerContentScripts([
              { id: id, matches: [pattern], js: ['page.js', 'capture.js'], allFrames: false },
            ]);
        return add
          .then(function () {
            // This page is already loaded: start on it too.
            return api.scripting.executeScript({
              target: { tabId: tab.id },
              files: ['page.js', 'capture.js'],
            });
          })
          .then(function () {
            return { ok: true, on: true };
          });
      });
    });
  }

  function forget(message) {
    // The only origin taken from a message: the popup names one the host listed.
    return ask({ op: 'share', origin: message.origin, id: message.id, forget: true });
  }

  function fillNew(value) {
    return activeTab().then(function (tab) {
      var scan = scans.get(tab.id);
      var targets = ((scan && scan.fields) || []).filter(function (f) {
        return f.type === 'password' && f.new;
      });
      if (!targets.length) return { ok: false, message: 'No new-password field here' };
      return Promise.all(
        targets.map(function (f) {
          return put(tab.id, f.fid, value, scan.origin);
        }),
      ).then(function () {
        return { ok: true };
      });
    });
  }

  /** What was read or typed against one vault must not be acted on in another. */
  function switched(answer) {
    if (answer.ok) {
      scans.clear();
      names.clear();
      Array.from(drafts.keys()).forEach(drop);
    }
    return answer;
  }

  var popupOps = {
    page: scanTab,
    fill: fill,
    pending: card,
    decide: function (m) {
      return decide(m.choice);
    },
    watch: function (m) {
      return watch(m.on);
    },
    forget: forget,
    fillNew: function (m) {
      return fillNew(m.value);
    },
    search: function (m) {
      return activeTab()
        .catch(function () {
          return { origin: undefined };
        })
        .then(function (tab) {
          return ask({ op: 'search', origin: tab.origin, query: m.query, all: m.all === true });
        });
    },
    vault: function () {
      return ask({ op: 'vault' });
    },
    vaultUse: function (m) {
      var request = { op: 'vault_use', server: String(m.server || '') };
      // Passed straight to the local program and kept nowhere here.
      if (m.password) {
        request.user = String(m.user || '');
        request.password = String(m.password);
        request.totp = String(m.totp || '');
      }
      return ask(request).then(switched);
    },
    vaultSignout: function () {
      return ask({ op: 'vault_signout' }).then(switched);
    },
    copy: function (m) {
      return ask({ op: 'copy', id: m.id, want: m.want });
    },
    generate: function (m) {
      return ask({ op: 'generate', length: m.length, symbols: m.symbols });
    },
  };

  /** The keyboard shortcut fills only when there is nothing to choose and nothing to confirm. */
  function shortcut() {
    return scanTab().then(function (page) {
      var fields = (page.fields || []).filter(function (f) {
        // Keys are filled from the popup only, never by a keypress.
        return f.kind !== 'none' && f.type !== 'secret';
      });
      var sure =
        page.ok &&
        !page.lookalike_of &&
        fields.length > 0 &&
        fields.every(function (f) {
          return f.kind === 'own' && f.candidates.length === 1;
        });
      if (!sure) {
        return activeTab().then(function (tab) {
          badge(tab.id, '?');
        });
      }
      return fields.reduce(function (chain, f) {
        if (f.type === 'otp' && !f.candidates[0].has_totp) return chain;
        return chain.then(function () {
          return fill({ fid: f.fid, id: f.candidates[0].id });
        });
      }, Promise.resolve());
    });
  }

  api.runtime.onMessage.addListener(function (message, sender, sendResponse) {
    if (sender.id !== api.runtime.id || !message) return false;
    if (message.type === 'unv-username') {
      var from = sender.tab && sender.frameId === 0 && originOf(sender.url);
      if (from) {
        var username = String(message.username || '');
        names.set(sender.tab.id, { origin: from, username: username, at: Date.now() });
      }
      return false;
    }
    if (message.type === 'unv-capture') {
      // Top frame of a tab only: an embedded frame is not the site in the address bar.
      if (sender.tab && sender.frameId === 0) capture(message, sender);
      return false;
    }
    // Everything else comes from the popup, an extension page, never from a tab.
    if (message.type !== 'unv-pm' || sender.tab) return false;
    var op = Object.prototype.hasOwnProperty.call(popupOps, message.op) && popupOps[message.op];
    if (!op) return false;
    op(message).then(sendResponse, function (e) {
      sendResponse({ ok: false, message: String((e && e.message) || e) });
    });
    return true;
  });

  if (api.tabs && api.tabs.onRemoved) {
    api.tabs.onRemoved.addListener(function (tabId) {
      names.delete(tabId);
      drop(tabId);
    });
  }
  if (api.commands) {
    api.commands.onCommand.addListener(function (name) {
      if (name === 'fill-login') shortcut().catch(function () {});
    });
  }

  root.UnvGuardBackground = { ask: ask };
})(typeof globalThis !== 'undefined' ? globalThis : this);
