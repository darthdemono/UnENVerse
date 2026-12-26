// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
/**
 * Runs only on sites where the person switched "offer to save" on. When they themselves press a
 * button or Enter, what they typed goes to the background script. Nothing comes back to the page.
 */
(function (root) {
  'use strict';

  function collect(doc) {
    var page = root.UnvPage;
    var fields = page.scan(doc).filter(function (f) {
      return f.type === 'password' && page.element(f.fid).value;
    });
    if (!fields.length) return null;
    var field =
      fields.filter(function (f) {
        return f.new;
      })[0] || fields[0];
    return {
      type: 'unv-capture',
      username: field.user ? page.element(field.user).value : '',
      password: page.element(field.fid).value,
      new: field.new,
      field: { near: field.near, context: field.context, hint: field.hint },
    };
  }

  function install(doc, send, hooks) {
    var last = '';
    function onGesture(e) {
      // Only the person's own gesture: a script calling click() or requestSubmit() is not one.
      if (!e.isTrusted && !(hooks && hooks.allowSynthetic)) return;
      var t = e.target;
      if (e.type === 'keydown' && (e.key !== 'Enter' || !t.matches('input'))) return;
      if (e.type === 'click' && !t.closest('button,[type=submit],[role=button]')) return;
      var message = collect(doc);
      if (!message || message.password === last) return;
      last = message.password;
      send(message);
    }
    doc.addEventListener('click', onGesture, true);
    doc.addEventListener('keydown', onGesture, true);
  }

  root.UnvCapture = { install: install, collect: collect };

  var api =
    typeof browser !== 'undefined' ? browser : typeof chrome !== 'undefined' ? chrome : null;
  if (api && api.runtime && api.runtime.sendMessage && !root.UnvCaptureOn) {
    root.UnvCaptureOn = true;
    install(document, function (message) {
      api.runtime.sendMessage(message);
    });
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
