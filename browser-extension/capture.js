// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
/**
 * Runs only on sites where the person switched "offer to save" on. When they themselves press a
 * button or Enter, what they typed goes to the background script. Nothing comes back to the page.
 */
(function (root) {
  'use strict';

  /**
   * Which of the filled password boxes holds the password that now counts. On a change form that
   * is the one typed twice, never the old one standing first.
   */
  function chosen(page, fields) {
    var named = fields.filter(function (f) {
      return page.element(f.fid).autocomplete === 'new-password';
    });
    if (named.length) return named[0];
    var twice = fields.filter(function (f, i) {
      return fields.some(function (o, j) {
        return j !== i && page.element(o.fid).value === page.element(f.fid).value;
      });
    });
    if (twice.length) return twice[0];
    return fields.length > 2 ? fields[1] : fields[0];
  }

  function collect(doc) {
    var page = root.UnvPage;
    var all = page.scan(doc);
    var fields = all.filter(function (f) {
      return f.type === 'password' && page.element(f.fid).value;
    });
    if (!fields.length) {
      // The first step of a two-step login: remember the name for the password that follows.
      var first = all.filter(function (f) {
        return f.type === 'username' && page.element(f.fid).value;
      })[0];
      return first
        ? { type: 'unv-username', username: page.element(first.fid).value, password: '' }
        : null;
    }
    var field = chosen(page, fields);
    return {
      type: 'unv-capture',
      username: field.user ? page.element(field.user).value : '',
      password: page.element(field.fid).value,
      new: field.new,
      field: { near: field.near, context: field.context, hint: field.hint },
    };
  }

  function secretMessage(value, field) {
    return {
      type: 'unv-capture',
      secret: true,
      username: '',
      password: value,
      new: false,
      field: { near: field.near, context: field.context, hint: field.hint },
    };
  }

  /** What is in the key and token boxes right now. */
  function collectSecrets(doc) {
    var page = root.UnvPage;
    return page
      .scan(doc)
      .filter(function (f) {
        return f.type === 'secret' && page.element(f.fid).value;
      })
      .map(function (f) {
        return secretMessage(page.element(f.fid).value, f);
      });
  }

  /** A single unbroken run long enough to be a key; the host decides whether it is one. */
  function keyShaped(text) {
    var v = String(text || '').trim();
    // Authenticator keys are printed in groups of four.
    if (/^([A-Za-z2-7]{4}[ -]){3,}[A-Za-z2-7]{1,4}$/.test(v)) v = v.replace(/[ -]/g, '');
    return v.length >= 16 && v.length <= 4096 && !/\s/.test(v) ? v : '';
  }

  /** The value a "Copy" button stands beside: keys shown once are often only ever copied. */
  function beside(button) {
    for (var n = button.parentElement, i = 0; n && i < 3; n = n.parentElement, i++) {
      var found = n.querySelectorAll('input,textarea,code,pre');
      for (var j = 0; j < found.length; j++) {
        var value = keyShaped('value' in found[j] ? found[j].value : found[j].textContent);
        if (value) return { el: found[j], value: value };
      }
    }
    return null;
  }

  function install(doc, send, hooks) {
    var sent = new Set();
    function deliver(message) {
      var key = message && JSON.stringify([message.username, message.password]);
      if (!message || sent.has(key)) return;
      sent.add(key);
      send(message);
    }
    function copied(value, el) {
      if (value) deliver(secretMessage(value, root.UnvPage.describe(el, 'secret')));
    }
    function trusted(e) {
      return e.isTrusted || (hooks && hooks.allowSynthetic);
    }
    function onGesture(e) {
      // Only the person's own gesture: a script calling click() or requestSubmit() is not one.
      if (!trusted(e)) return;
      // Inside a shadow root the event is retargeted to its host.
      var t = e.composedPath()[0];
      if (e.type === 'keydown' && (e.key !== 'Enter' || !t.matches('input'))) return;
      if (e.type === 'click' && !t.closest('button,[type=submit],[type=button],[role=button]'))
        return;
      if (e.type === 'click') {
        var button = t.closest('button,[role=button]');
        var label = button && button.textContent + ' ' + (button.getAttribute('aria-label') || '');
        if (/copy/i.test(label || '')) {
          var shown = beside(button);
          if (shown) copied(shown.value, shown.el);
          return;
        }
      }
      deliver(collect(doc));
      collectSecrets(doc).forEach(deliver);
    }
    // Settings pages often save a key as soon as the box loses focus.
    function onChange(e) {
      if (!trusted(e) || !e.target.matches('input,textarea')) return;
      collectSecrets(doc).forEach(deliver);
    }
    function onCopy(e) {
      var at = e.target.nodeType === 1 ? e.target : e.target.parentElement;
      if (!trusted(e) || !at) return;
      var box = 'selectionStart' in at && at.selectionStart !== null;
      var text = box
        ? at.value.slice(at.selectionStart, at.selectionEnd)
        : String(doc.getSelection() || '');
      copied(keyShaped(text), at);
    }
    doc.addEventListener('click', onGesture, true);
    doc.addEventListener('keydown', onGesture, true);
    doc.addEventListener('change', onChange, true);
    doc.addEventListener('copy', onCopy, true);
  }

  root.UnvCapture = { install: install, collect: collect, collectSecrets: collectSecrets };

  var api =
    typeof browser !== 'undefined' ? browser : typeof chrome !== 'undefined' ? chrome : null;
  if (api && api.runtime && api.runtime.sendMessage && !root.UnvCaptureOn) {
    root.UnvCaptureOn = true;
    install(document, function (message) {
      api.runtime.sendMessage(message);
    });
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
