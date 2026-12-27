// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
/**
 * Injected into the top frame only when the person opens the popup, presses the shortcut, or has
 * switched "offer to save" on for the site. It describes login fields and fills one when told to.
 * It draws nothing: a page has nothing of ours to cover, restyle or watch.
 */
(function (root) {
  'use strict';
  if (root.UnvPage) return;

  var ids = new Map();
  /** First box of a code split one character per box, to the whole run. */
  var runs = new Map();
  var next = 1;

  function fid(el) {
    if (!ids.has(el)) ids.set(el, next++);
    return ids.get(el);
  }

  function visible(el) {
    if (!el.isConnected || el.disabled || el.readOnly || el.type === 'hidden') return false;
    var box = el.getBoundingClientRect();
    if (box.width < 2 || box.height < 2) return false;
    for (var n = el; n && n.nodeType === 1; n = n.parentElement) {
      var s = getComputedStyle(n);
      if (s.display === 'none' || s.visibility === 'hidden') return false;
      if (s.opacity !== '' && Number(s.opacity) <= 0.1) return false;
    }
    return true;
  }

  function clean(list) {
    var out = [];
    list.forEach(function (t) {
      var v = (t || '').replace(/\s+/g, ' ').trim().slice(0, 200);
      if (v && out.indexOf(v) < 0) out.push(v);
    });
    return out.slice(0, 8);
  }

  /** Words on the field itself. */
  function near(el) {
    var texts = Array.prototype.map.call(el.labels || [], function (l) {
      return l.textContent;
    });
    (el.getAttribute('aria-labelledby') || '').split(' ').forEach(function (id) {
      var n = id && el.ownerDocument.getElementById(id);
      if (n) texts.push(n.textContent);
    });
    ['placeholder', 'aria-label', 'name', 'id', 'title'].forEach(function (a) {
      texts.push(el.getAttribute(a));
    });
    return clean(texts);
  }

  /** Words around the field: the legend, the nearest heading, the submit button. */
  function context(el) {
    var texts = [];
    var set = el.closest('fieldset');
    if (set && set.querySelector('legend')) texts.push(set.querySelector('legend').textContent);
    for (var n = el.parentElement, i = 0; n && i < 6 && n !== el.ownerDocument.body; i++) {
      var h = n.querySelector('h1,h2,h3,h4');
      if (h) {
        texts.push(h.textContent);
        break;
      }
      n = n.parentElement;
    }
    var form = el.form || el.closest('form');
    var submit = form && form.querySelector('[type=submit],button:not([type])');
    if (submit) texts.push(submit.textContent || submit.value);
    return clean(texts);
  }

  function describe(el, type) {
    return {
      fid: fid(el),
      type: type,
      new: false,
      near: near(el),
      context: context(el),
      hint: el.name || el.id || el.getAttribute('autocomplete') || '',
    };
  }

  function isPassword(el) {
    return el.type === 'password' || /(current|new)-password/.test(el.autocomplete || '');
  }

  function isText(el) {
    return ['text', 'email', 'tel', ''].indexOf(el.getAttribute('type') || '') >= 0;
  }

  function isOtp(el) {
    if (el.autocomplete === 'one-time-code') return true;
    return (
      /otp|totp|2fa|mfa|one.?time|verification.?code|auth(entication|enticator)?.?code|\d.?digit.?code/i.test(
        near(el).join(' '),
      ) &&
      (isText(el) || el.type === 'number')
    );
  }

  function isEmail(el) {
    return el.type === 'email' || /e.?mail/i.test(near(el).join(' '));
  }

  function isUser(el) {
    return (
      el.autocomplete === 'username' ||
      isEmail(el) ||
      /user|login|identifier|account.?(name|id)/i.test(near(el).join(' '))
    );
  }

  /** Four to eight one-character boxes in a row are one code. */
  function codeBoxes(inputs) {
    var found = [];
    var run = [];
    inputs.concat([null]).forEach(function (el) {
      var digit = el && el.maxLength === 1 && (isText(el) || /number|password/.test(el.type));
      if (digit && (!run.length || run[0].form === el.form)) return run.push(el);
      if (run.length >= 4 && run.length <= 8) found.push(run);
      run = digit ? [el] : [];
    });
    return found;
  }

  var KEY_WORDS =
    /api.?(key|token|secret)|access.?(key|token)|secret|token|webhook|private.?key|connection.?string|database.?url|ical|calendar.?(url|address|feed|link)|\.ics/i;

  /** A box that asks for a key, token or secret address rather than a login. */
  function isSecret(el) {
    var tag = el.tagName;
    if (tag !== 'TEXTAREA' && !isText(el) && ['password', 'url'].indexOf(el.type) < 0) return false;
    var words = near(el).join(' ');
    return KEY_WORDS.test(words) && !/csrf|captcha/i.test(words) && !isOtp(el);
  }

  /** Every input, including those inside open shadow roots, in document order. */
  function boxesIn(root_) {
    var out = [];
    Array.prototype.forEach.call(root_.querySelectorAll('*'), function (el) {
      if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') out.push(el);
      if (el.shadowRoot) out = out.concat(boxesIn(el.shadowRoot));
    });
    return out;
  }

  function scan(doc) {
    doc = doc || document;
    var boxes = boxesIn(doc).filter(visible);
    var secrets = boxes.filter(isSecret);
    var inputs = boxes.filter(function (el) {
      return el.tagName === 'INPUT' && secrets.indexOf(el) < 0;
    });
    var out = [];
    var paired = [];
    runs.clear();
    codeBoxes(inputs).forEach(function (run) {
      runs.set(run[0], run);
      out.push(describe(run[0], 'otp'));
      paired = paired.concat(run);
    });
    inputs = inputs.filter(function (el) {
      return paired.indexOf(el) < 0;
    });
    inputs.forEach(function (el, i) {
      if (!isPassword(el)) return;
      var field = describe(el, 'password');
      var scope = el.form || el.closest('fieldset,section,[role=dialog]') || doc;
      var twins = inputs.filter(function (o) {
        return isPassword(o) && scope.contains(o);
      });
      field.new = el.autocomplete === 'new-password' || twins.length > 1;
      for (var j = i - 1; j >= 0; j--) {
        var o = inputs[j];
        if (isPassword(o)) break;
        if (isText(o) && !isOtp(o) && scope.contains(o)) {
          field.user = fid(o);
          field.userEmail = isEmail(o);
          paired.push(o);
          break;
        }
      }
      out.push(field);
    });
    var hasPassword = out.some(function (f) {
      return f.type === 'password';
    });
    inputs.forEach(function (el) {
      if (isPassword(el) || paired.indexOf(el) >= 0) return;
      if (isOtp(el)) out.push(describe(el, 'otp'));
      else if (!hasPassword && (isText(el) || el.type === 'email') && isUser(el)) {
        var field = describe(el, 'username');
        field.email = isEmail(el);
        out.push(field);
      }
    });
    secrets.forEach(function (el) {
      out.push(describe(el, 'secret'));
    });
    return out;
  }

  function element(id) {
    var found = null;
    ids.forEach(function (n, el) {
      if (n === id) found = el;
    });
    return found;
  }

  function put(el, value) {
    var proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement : HTMLInputElement;
    var setter = Object.getOwnPropertyDescriptor(proto.prototype, 'value').set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }

  function fill(id, value, expectedOrigin) {
    var el = element(id);
    // The tab may have moved to another site since the value was asked for.
    if (location.origin !== expectedOrigin || !el || !visible(el)) return false;
    var run = runs.get(el);
    if (run && run.length === value.length) {
      run.forEach(function (box, i) {
        put(box, value[i]);
      });
    } else put(el, value);
    return true;
  }

  root.UnvPage = { scan: scan, fill: fill, element: element, describe: describe };
})(typeof globalThis !== 'undefined' ? globalThis : this);
