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

    function show(view) {
      ['home', 'vaults', 'gen'].forEach(function (id) {
        $(id).hidden = id !== view;
      });
      $('gen-open').setAttribute('aria-pressed', String(view === 'gen'));
    }

    function avatar(name) {
      var a = el('span', (name.trim()[0] || '?').toUpperCase(), 'avatar');
      a.setAttribute('aria-hidden', 'true');
      var hue = 0;
      for (var i = 0; i < name.length; i++) hue = (hue * 31 + name.charCodeAt(i)) % 360;
      a.style.setProperty('--hue', hue);
      return a;
    }

    function who(title, sub) {
      var box = el('span', '', 'who');
      box.append(el('strong', title), el('span', sub, 'dim'));
      return box;
    }

    function host(url) {
      return url ? url.replace(/^https?:\/\//, '') : 'This computer';
    }

    function failed(answer) {
      if (answer && answer.ok) return false;
      var why = (answer && answer.message) || 'No answer';
      if (answer && answer.error === 'offline')
        why += '. The local program is not connected: run unv guard install-host.';
      status(why);
      // A locked or signed-out vault is fixed in the picker, so go there.
      if (answer && answer.error === 'unavailable') openVaults(why);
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
      var box = el('div', '', field.kind === 'own' ? 'item' : 'item warn');
      var sub = account.username || (field.near && field.near[0]) || '';
      box.append(avatar(account.name), who(TITLE[field.kind] + account.name, sub));
      if (field.type !== 'otp' || account.has_totp)
        box.append(
          button(
            field.type === 'otp' ? 'Fill code' : 'Fill',
            function () {
              fill(field, account, false);
            },
            'primary',
          ),
        );
      (account.shared_with || []).forEach(function (other) {
        var row = el('div', 'Also used on ' + other + ' ', 'extra');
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
      $('logins-title').hidden = !any;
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
      var box = el('details', '');
      var head = el('summary', '');
      head.append(avatar(account.name), who(account.name, account.username || account.type));
      if (account.warning) head.append(el('span', '!', 'note'));
      box.append(head);
      var actions = el('div', '', 'actions');
      if (account.warning) actions.append(el('div', account.warning, 'note'));
      var wants = [['Copy secret', 'password']];
      if (account.username) wants.unshift(['Copy name', 'username']);
      if (account.has_totp) wants.push(['Copy code', 'otp']);
      wants.forEach(function (w) {
        actions.append(
          button(w[0], function () {
            copy(account, w[1]);
          }),
        );
      });
      box.append(actions);
      return box;
    }

    var asked = 0;
    /** The item list: everything when the box is empty, this site's first. */
    function search() {
      var mine = ++asked;
      var query = $('search').value.trim();
      return send('search', { query: query, all: !query }).then(function (a) {
        // A slower, older answer must not replace a newer one.
        if (mine !== asked || !a || !a.ok) return;
        var list = $('results');
        var entries = a.entries || [];
        list.textContent = '';
        entries.forEach(function (account) {
          list.append(result(account));
        });
        $('results-title').hidden = !entries.length;
        $('results-title').textContent = query ? 'Results' : 'All items';
        if (query) status(entries.length ? '' : 'Nothing found');
      });
    }
    $('search').addEventListener('input', function () {
      show('home');
      search();
    });

    // ── Which vault ──

    function signinForm(url) {
      $('vault-list').hidden = true;
      $('signin').hidden = false;
      $('signin-url').value = url;
      $('signin-url-row').hidden = !!url;
      (url ? $('signin-pass') : $('signin-url')).focus();
    }

    function vaultRow(name, sub, current, onClick) {
      var row = button('', onClick, current ? 'vault-row current' : 'vault-row');
      row.append(avatar(name), who(name, sub), el('span', current ? 'In use' : ''));
      return row;
    }

    function paintVaults(v) {
      $('vault-name').textContent = host(v.server);
      var list = $('vault-list');
      list.textContent = '';
      list.append(
        vaultRow('This computer', 'The unlocked desktop app', !v.server, function () {
          use({ server: '' });
        }),
      );
      var signedIn = false;
      v.servers.forEach(function (s) {
        var current = s.url === v.server;
        if (current) signedIn = s.signed_in;
        var sub = s.signed_in ? 'Signed in' : 'Sign in needed';
        list.append(
          vaultRow(host(s.url), sub, current, function () {
            if (s.signed_in) use({ server: s.url });
            else signinForm(s.url);
          }),
        );
      });
      list.append(
        vaultRow('Add a server', 'Sign in to unv-server', false, function () {
          signinForm('');
        }),
      );
      $('signout').hidden = !signedIn;
    }

    function loadVaults() {
      return send('vault').then(function (v) {
        if (v && v.ok && v.servers) paintVaults(v);
      });
    }

    function openVaults(why) {
      show('vaults');
      $('vault-list').hidden = false;
      $('signin').hidden = true;
      $('vault-status').textContent = why || '';
      loadVaults();
    }

    function clearItems() {
      $('logins').textContent = '';
      $('logins-title').hidden = true;
      $('results').textContent = '';
      $('results-title').hidden = true;
      $('pending').hidden = true;
      status('');
    }

    /** Changes vault, then shows that vault's items for this page. */
    function switched(a) {
      if (!a || !a.ok) {
        $('vault-status').textContent = (a && a.message) || 'No answer';
        return;
      }
      paintVaults(a);
      $('signin').hidden = true;
      $('vault-status').textContent = '';
      clearItems();
      show('home');
      return scan().then(search);
    }

    function use(choice) {
      $('vault-status').textContent = choice.password ? 'Signing in…' : '';
      send('vaultUse', choice).then(switched);
    }

    $('signin').addEventListener('submit', function (event) {
      event.preventDefault();
      var choice = {
        server: $('signin-url').value.trim(),
        user: $('signin-user').value.trim(),
        password: $('signin-pass').value,
        totp: $('signin-totp').value.trim(),
      };
      $('signin-pass').value = '';
      $('signin-totp').value = '';
      if (!choice.server || !choice.password) {
        $('vault-status').textContent = 'Type the server address and the password';
        return;
      }
      use(choice);
    });
    $('signout').addEventListener('click', function () {
      send('vaultSignout').then(function (a) {
        if (!a || !a.ok) {
          $('vault-status').textContent = (a && a.message) || 'No answer';
          return;
        }
        paintVaults(a);
        clearItems();
        $('vault-status').textContent = 'Signed out';
      });
    });
    $('vault-open').addEventListener('click', function () {
      if ($('vaults').hidden) openVaults('');
      else show('home');
    });
    $('vault-back').addEventListener('click', function () {
      // From the sign-in form, back to the list; from the list, back to the items.
      if (!$('signin').hidden) return openVaults('');
      show('home');
    });
    $('gen-open').addEventListener('click', function () {
      show($('gen').hidden ? 'gen' : 'home');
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

    function scan() {
      return send('page').then(function (page) {
        if (failed(page)) return;
        origin = page.origin;
        // The permission prompt names this origin, so it cannot be asked for before it is known.
        $('watch').disabled = false;
        $('site').textContent = host(page.origin);
        logins(page);
        return send('watch').then(function (w) {
          $('watch').checked = !!(w && w.on);
        });
      });
    }

    loadVaults();
    return send('pending')
      .then(function (a) {
        if (a && a.ok) pendingCard(a.card);
        return scan();
      })
      .then(search);
  }

  root.UnvPopup = { start: start };
  if (typeof document !== 'undefined' && document.getElementById('logins')) start(document);
})(typeof globalThis !== 'undefined' ? globalThis : this);
