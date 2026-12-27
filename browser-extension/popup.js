// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
/**
 * The whole visible part of the password manager. It asks the background script for names and
 * tells it what to do; a filled password never reaches this page. All text goes in through
 * textContent, because entry names and page words are data.
 */
(function (root) {
  'use strict';
  var api = typeof browser !== 'undefined' ? browser : chrome;

  function start(doc) {
    var $ = function (id) {
      return doc.getElementById(id);
    };
    var origin = '';

    function send(op, extra) {
      return api.runtime.sendMessage(Object.assign({ type: 'unv-pm', op: op }, extra));
    }

    function el(tag, text, cls) {
      var n = doc.createElement(tag);
      if (text) n.textContent = text;
      if (cls) n.className = cls;
      return n;
    }

    function button(label, onClick, cls) {
      var b = el('button', label, cls);
      b.type = 'button';
      b.addEventListener('click', onClick);
      return b;
    }

    function status(text) {
      $('status').textContent = text || '';
    }

    function failed(answer) {
      if (answer && answer.ok) return false;
      var why = (answer && answer.message) || 'No answer';
      if (answer && (answer.error === 'offline' || answer.error === 'unavailable'))
        why +=
          '. Run unv login in a terminal, or unlock the desktop app and allow the browser extension.';
      status(why);
      return true;
    }

    /** Shows the host's words and sends the fill again only on the person's yes. */
    function confirmThen(message, again) {
      var box = $('confirm');
      box.textContent = '';
      function close() {
        box.hidden = true;
      }
      var cancel = button('Cancel', close);
      box.append(
        el('p', message),
        cancel,
        button('Fill anyway', function () {
          close();
          again();
        }),
      );
      box.hidden = false;
      cancel.focus();
    }

    function fill(field, account, confirmed) {
      send('fill', { fid: field.fid, id: account.id, confirmed: confirmed }).then(function (a) {
        if (failed(a)) return;
        if (a.confirm)
          return confirmThen(a.confirm, function () {
            fill(field, account, true);
          });
        status('Filled');
      });
    }

    var TITLE = {
      own: '',
      borrowed: "Another service's: ",
      suggested: 'Never used on this site: ',
    };

    function accountCard(field, account) {
      var box = el('div', '', field.kind === 'own' ? 'card' : 'card warn');
      box.append(el('strong', TITLE[field.kind] + account.name));
      var label = field.type === 'otp' ? 'Fill code' : 'Fill';
      var line = el('div', account.username || (field.near && field.near[0]) || '', 'dim');
      box.append(line);
      if (field.type !== 'otp' || account.has_totp)
        box.append(
          button(
            label,
            function () {
              fill(field, account, false);
            },
            'primary',
          ),
        );
      (account.shared_with || []).forEach(function (other) {
        var row = el('div', 'Also used on ' + other + ' ');
        row.append(
          button('Forget', function () {
            send('forget', { id: account.id, origin: other }).then(function (a) {
              if (!failed(a)) row.remove();
            });
          }),
        );
        box.append(row);
      });
      return box;
    }

    function logins(page) {
      var list = $('logins');
      list.textContent = '';
      if (page.lookalike_of) {
        var warn = el(
          'div',
          'This page looks like ' + page.lookalike_of + ' but is not it. Nothing will be filled.',
          'card warn',
        );
        warn.setAttribute('role', 'alert');
        list.append(warn);
        return;
      }
      var any = false;
      page.fields.forEach(function (field) {
        field.candidates.forEach(function (account) {
          any = true;
          list.append(accountCard(field, account));
        });
      });
      if (!any) status(page.fields.length ? 'Nothing saved for this page' : 'No login fields here');
    }

    function decide(choice) {
      send('decide', { choice: choice }).then(function (a) {
        if (failed(a)) return;
        $('pending').hidden = true;
        status(
          a.also_update && a.also_update.length
            ? 'Saved. The old password is also stored at: ' + a.also_update.join(', ')
            : 'Done',
        );
      });
    }

    function pendingCard(card) {
      var box = $('pending');
      box.textContent = '';
      box.hidden = !card;
      if (!card) return;
      var box2 = el('div', '', 'card warn');
      var what = card.what || 'password';
      var say = {
        offer_save:
          what === 'password'
            ? 'Save the login you just typed on ' + card.origin + '?'
            : 'Save the ' + what + ' you just used on ' + card.origin + '?',
        offer_update:
          'The ' + what + ' for ' + card.name + ' differs from the one you typed. Update it?',
        offer_totp:
          'Add this 2FA key to your ' + card.name + ' login, so its codes can be filled here?',
        offer_share:
          'You typed your ' +
          card.name +
          ' ' +
          what +
          ' on ' +
          card.origin +
          '. Remember that it holds it?',
        mismatch:
          'What you typed differs from your stored ' +
          card.name +
          ' ' +
          what +
          '. If it changed, update it on its own site or in the app.',
        reuse_warning:
          'This new password is already your ' + card.name + ' password. Choose a different one.',
        danger:
          'You typed a password on a page that imitates ' +
          card.lookalike_of +
          '. Change that password now, on the real site.',
      };
      box2.append(el('p', say[card.action]));
      var choices = {
        offer_save: [['Save', 'save']],
        offer_update: [
          ['Update', 'update'],
          ['Save as separate', 'save'],
        ],
        offer_share: [
          ['Remember', 'share'],
          ['Save as separate', 'save'],
        ],
        offer_totp: [['Add 2FA', 'totp']],
        mismatch: what === 'password' ? [] : [['Save as separate', 'save']],
        reuse_warning: [],
        danger: [],
      }[card.action];
      choices.concat([['Dismiss', 'dismiss']]).forEach(function (c) {
        box2.append(
          button(c[0], function () {
            decide(c[1]);
          }),
        );
      });
      box.append(box2);
    }

    function copy(account, want) {
      return send('copy', { id: account.id, want: want }).then(function (a) {
        if (!failed(a)) status('Copied. The clipboard clears in ' + a.clears_in + ' seconds.');
      });
    }

    function result(account) {
      var box = el('div', '', 'card');
      box.append(el('strong', account.name));
      box.append(el('div', account.username || account.type, 'dim'));
      if (account.warning) box.append(el('div', account.warning, 'note'));
      var wants = [['Copy secret', 'password']];
      if (account.username) wants.unshift(['Copy name', 'username']);
      if (account.has_totp) wants.push(['Copy code', 'otp']);
      wants.forEach(function (w) {
        box.append(
          button(w[0], function () {
            copy(account, w[1]);
          }),
        );
      });
      return box;
    }

    var asked = 0;
    $('search').addEventListener('input', function () {
      var mine = ++asked;
      var query = $('search').value;
      var list = $('results');
      if (!query.trim()) {
        list.textContent = '';
        return;
      }
      send('search', { query: query }).then(function (a) {
        // A slower, older answer must not replace a newer one.
        if (mine !== asked || failed(a)) return;
        list.textContent = '';
        a.entries.forEach(function (account) {
          list.append(result(account));
        });
        status(a.entries.length ? '' : 'Nothing found');
      });
    });

    $('generate').addEventListener('click', function () {
      send('generate', { length: Number($('length').value), symbols: $('symbols').checked }).then(
        function (a) {
          if (failed(a)) return;
          $('generated').textContent = a.value;
          $('copy').hidden = false;
          $('use').hidden = false;
        },
      );
    });
    $('copy').addEventListener('click', function () {
      navigator.clipboard.writeText($('generated').textContent).then(function () {
        status('Copied. Clears in 30 seconds while this stays open.');
        setTimeout(function () {
          navigator.clipboard.writeText('');
        }, 30000);
      });
    });
    $('use').addEventListener('click', function () {
      send('fillNew', { value: $('generated').textContent }).then(function (a) {
        if (!failed(a)) status('Filled');
      });
    });
    $('watch').addEventListener('change', function () {
      var on = $('watch').checked;
      // Asked here because a browser grants a permission only during a click.
      var allowed = on
        ? api.permissions.request({ origins: [origin.replace(/:\d+$/, '') + '/*'] })
        : Promise.resolve(true);
      allowed.then(function (yes) {
        if (!yes) {
          $('watch').checked = false;
          return;
        }
        send('watch', { on: on }).then(failed);
      });
    });

    return send('pending')
      .then(function (a) {
        if (a && a.ok) pendingCard(a.card);
        return send('page');
      })
      .then(function (page) {
        if (failed(page)) return;
        origin = page.origin;
        // The permission prompt names this origin, so it cannot be asked for before it is known.
        $('watch').disabled = false;
        $('site').textContent = page.origin + (page.vault ? ' · vault: ' + page.vault : '');
        logins(page);
        return send('watch').then(function (w) {
          $('watch').checked = !!(w && w.on);
        });
      });
  }

  root.UnvPopup = { start: start };
  if (typeof document !== 'undefined' && document.getElementById('logins')) start(document);
})(typeof globalThis !== 'undefined' ? globalThis : this);
