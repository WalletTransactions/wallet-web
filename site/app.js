// SPA-логика wallet-web. Без фреймворков/сборки — тот же стиль, что раньше
// был в inline <script> у google-auth/wallet-bff (см. историю в README).
//
// Как узнаём, залогинены ли: cookie "session" — httpOnly, JS её прочитать
// НЕ МОЖЕТ (и не должен — именно ради защиты от XSS-кражи токена она такая).
// Поэтому вместо чтения cookie дёргаем GET /auth/me с credentials:'include'
// — браузер сам приложит cookie, сервер (google-auth) сам её проверит и
// отдаст 200+данные пользователя либо 401. Тот же приём для любого другого
// защищённого вызова (wallet-api).
(function () {
  'use strict';

  var app = document.getElementById('app');

  // Пользователь из последнего успешного GET /auth/me — нужен, чтобы кнопка
  // "Назад" на экране /admin/users могла вернуться в дашборд без лишнего
  // сетевого запроса (сам объект не меняется, пока не перелогинились).
  var currentUser = null;

  // "Посмотреть как клиент" (Role::Admin, кнопка в renderAdminTable) —
  // {id, email} пользователя, чей леджер сейчас показывают "Отчёты", или
  // null вне этого режима. Единственное место, которое его читает —
  // fetchReport() ниже (подмешивает as_user_id в КАЖДЫЙ запрос к
  // /api/reports/*, см. её комментарий и wallet-report/README.md,
  // "Посмотреть как клиент"); renderReports()/renderAdminTable() только
  // выставляют и показывают его, сами отчётные функции не меняются вовсе —
  // им всё равно, чей это леджер, они просто рисуют то, что пришло.
  var viewAsUser = null;

  // Токен из /join/<token> (org/docs/TODO_mobile_sync.md, Фаза 6, п. 9.4) —
  // должен пережить полный уход на google.com и обратно (Google-логин это
  // обычная навигация браузера, JS-состояние вкладки такой переход не
  // переживает), а google-auth после входа всегда возвращает на "/", не на
  // исходный /join/<token> (см. google.cpp, res.set_redirect("/")) — поэтому
  // localStorage, а не модульная переменная: он приходит и после полной
  // перезагрузки. try/catch — тот же приём, что у SIDEBAR_COLLAPSED_KEY
  // ниже (приватный режим/заблокированное хранилище не должны ронять вход).
  var PENDING_INVITE_TOKEN_KEY = 'pendingInviteToken';

  function getPendingInviteToken() {
    try {
      return localStorage.getItem(PENDING_INVITE_TOKEN_KEY);
    } catch (e) {
      return null;
    }
  }

  function setPendingInviteToken(token) {
    try {
      localStorage.setItem(PENDING_INVITE_TOKEN_KEY, token);
    } catch (e) {
      // приватный режим/заблокированное хранилище — приглашение придётся
      // принимать по ссылке ещё раз после логина, вход при этом не ломается
    }
  }

  function clearPendingInviteToken() {
    try {
      localStorage.removeItem(PENDING_INVITE_TOKEN_KEY);
    } catch (e) {
      // см. setPendingInviteToken выше
    }
  }

  // "/join/xxxxx" -> "xxxxx"; null — путь не похож на приглашение.
  function parseJoinPath(pathname) {
    var m = /^\/join\/([^/]+)\/?$/.exec(pathname || '');
    return m ? decodeURIComponent(m[1]) : null;
  }

  // Экранирует и кавычки: результат вставляется не только в текст, но и в
  // значения атрибутов в "…" (title= с именем категории, value= с комментарием,
  // строки импортированной выписки). Прежний вариант через textContent/innerHTML
  // кавычки не трогал — имя `x" onmouseover="…` выходило из атрибута (stored XSS).
  // null → '' как у textContent; прочее — через String().
  var HTML_ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  function escapeHtml(s) {
    if (s === null) return '';
    return String(s).replace(/[&<>"']/g, function (c) { return HTML_ESCAPES[c]; });
  }

  // Синоним escapeHtml (он сам экранирует кавычки) — оставлен, чтобы места,
  // явно помеченные как атрибутные, читались как раньше.
  function escapeAttr(s) {
    return escapeHtml(s);
  }

  // .card.wide — существовавший, но раньше нигде не применявшийся класс в
  // style.css (max-width 900px вместо обычных 460 — для таблиц). Экраны с
  // таблицей (список пользователей, отчёты) включают его, обычные узкие
  // экраны (логин, дашборд, ошибка) — выключают при заходе.
  function setWide(isWide) {
    // Сброс полноэкранного сайдбар-режима "Отчётов" (см. body.reports-open в
    // style.css) — вызывается ЛЮБЫМ другим экраном верхнего уровня
    // (renderLogin/renderError/renderSettings/renderAdminTable), поэтому
    // безопасно чистить его здесь один раз, а не в каждом из них отдельно.
    // Сам renderReports() эту функцию не вызывает — он выставляет
    // reports-open явно (см. её же комментарий).
    document.body.classList.remove('reports-open');
    app.classList.toggle('wide', isWide);
  }

  function roleBadgeHtml(role) {
    if (role === 'admin') return '<span class="badge admin">admin</span>';
    if (role === 'support') return '<span class="badge support">support</span>';
    return '<span class="badge user">user</span>';
  }

  // Access-токен живёт недолго (см. ACCESS_TOKEN_TTL_SECS на google-auth) —
  // если истёк, пока страница открыта, один раз тихо обновляем его через
  // /auth/refresh (по cookie refresh_token, Path=/auth) и повторяем запрос.
  function apiFetch(url, options) {
    return fetch(url, options).then(function (res) {
      if (res.status !== 401) return res;
      return fetch('/auth/refresh', { method: 'POST', credentials: 'include' }).then(
        function (refreshRes) {
          if (!refreshRes.ok) return res; // refresh тоже не удался — отдаём исходный 401
          return fetch(url, options);
        }
      );
    });
  }

  // Общая для renderLogin() и renderJoinLogin() (приглашение по ссылке,
  // см. "Доступ и приглашения" ниже) — сама кнопка одна и та же, разнится
  // только текст над ней.
  function googleLoginLinkHtml() {
    return (
      '<a class="google-btn" href="/auth/google">' +
      '<svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true">' +
      '<path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3c-1.6 4.7-6.1 8-11.3 8-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34.6 6.1 29.6 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.7-.4-3.5z"/>' +
      '<path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.6 15.9 18.9 13 24 13c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34.6 6.1 29.6 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/>' +
      '<path fill="#4CAF50" d="M24 44c5.5 0 10.4-1.9 14.3-5.1l-6.6-5.6C29.6 35 26.9 36 24 36c-5.2 0-9.6-3.3-11.3-7.9l-6.6 5.1C9.6 39.6 16.3 44 24 44z"/>' +
      '<path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.3-2.3 4.3-4.2 5.7l6.6 5.6C41.5 36.4 44 30.6 44 24c0-1.3-.1-2.7-.4-3.5z"/>' +
      '</svg>' +
      'Войти через Google</a>'
    );
  }

  // ---- Вход по email и паролю (change add-password-login) ----
  // Набор способов определяет сервер: GET /auth/methods запрашивается при каждом
  // показе экрана входа (и приглашения, и настроек) — переключение AUTH_METHODS
  // на сервере видно без выката статики. Тексты ошибок — по кодам google-auth.

  var AUTH_INSECURE_WARNING = 'Соединение не защищено: пароль будет передан открытым текстом.';
  var AUTH_MIN_PASSWORD = 10;

  function fetchAuthMethods() {
    return fetch('/auth/methods', { credentials: 'include' })
      .then(function (res) {
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.json();
      })
      .then(function (data) {
        return { methods: data.methods || [], registration: !!data.registration };
      });
  }

  function authHasMethod(info, name) {
    return info.methods.indexOf(name) !== -1;
  }

  // POST с JSON-телом без тихого продления (apiFetch): 401 здесь — «неверный
  // пароль», а не «истёк access-токен», и повтор запроса через refresh посчитал
  // бы неудачную попытку дважды в лимите google-auth.
  function authPostJson(url, body) {
    return fetch(url, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }).then(function (res) {
      return res.json().catch(function () { return null; }).then(function (data) {
        return { res: res, data: data };
      });
    });
  }

  // Текст ошибки ответа ручек пароля (login/register/password) по коду.
  function authErrorText(r) {
    var res = r.res;
    var err = r.data && r.data.error ? r.data.error : '';
    if (res.status === 429) {
      var sec = parseInt(res.headers.get('Retry-After'), 10);
      var min = sec > 0 ? Math.ceil(sec / 60) : 1;
      return 'Слишком много попыток. Повторите через ' + min + ' мин.';
    }
    if (res.status === 403 && err === 'insecure_transport') {
      return 'Вход по паролю доступен только по защищённому соединению (https).';
    }
    if (res.status === 403 && err === 'registration_closed') return 'Регистрация закрыта администратором.';
    if (res.status === 403 && err === 'auth_method_disabled') return 'Вход по паролю отключён на сервере.';
    if (res.status === 400 || res.status === 401) return err || 'Неверный email или пароль';
    return 'Не удалось связаться с сервером: ' + (err || 'HTTP ' + res.status);
  }

  function setAuthMessage(id, text) {
    var el = document.getElementById(id);
    if (!el) return;
    el.textContent = text || '';
    el.hidden = !text;
  }

  function authInsecureWarningHtml() {
    return location.protocol === 'https:' ? '' : '<p class="err auth-warn">' + escapeHtml(AUTH_INSECURE_WARNING) + '</p>';
  }

  // Вход по паролю: после 200 заново проходим проверку входа (boot) без
  // перезагрузки страницы. Токен приглашения при этом остаётся в localStorage и
  // принимается обычным путём (boot -> acceptPendingInviteIfAny). Промис с
  // {ok:true} либо {ok:false, text}.
  function authLogin(email, password) {
    return authPostJson('/auth/login', { email: email, password: password })
      .then(function (r) {
        if (r.res.ok) return { ok: true };
        return { ok: false, text: authErrorText(r) };
      })
      .catch(function (err) {
        return { ok: false, text: 'Не удалось связаться с сервером: ' + err.message };
      });
  }

  function loginFormHtml(info) {
    var password = authHasMethod(info, 'password');
    var google = authHasMethod(info, 'google');
    var html = '';
    if (password) {
      html +=
        authInsecureWarningHtml() +
        '<form class="auth-form" id="login-form" novalidate>' +
        '<label>Email<input type="email" id="login-email" autocomplete="username" required></label>' +
        '<label>Пароль<input type="password" id="login-password" autocomplete="current-password" required></label>' +
        '<p class="err" id="login-error" hidden></p>' +
        '<button type="submit" class="btn" id="login-submit">Войти</button>' +
        '</form>';
      if (info.registration) {
        html += '<p class="sub auth-switch"><a href="#" id="auth-to-register">Создать аккаунт</a></p>';
      }
    }
    if (password && google) html += '<p class="auth-divider">или</p>';
    if (google) html += googleLoginLinkHtml();
    return html;
  }

  function registerFormHtml() {
    return (
      authInsecureWarningHtml() +
      '<form class="auth-form" id="register-form" novalidate>' +
      '<label>Email<input type="email" id="register-email" autocomplete="username" required></label>' +
      '<label>Пароль<input type="password" id="register-password" autocomplete="new-password" required></label>' +
      '<label>Повторите пароль<input type="password" id="register-password2" autocomplete="new-password" required></label>' +
      '<label>Имя (необязательно)<input type="text" id="register-name" autocomplete="name"></label>' +
      '<p class="sub auth-hint">Адрес почты пока не подтверждается.</p>' +
      '<p class="err" id="register-error" hidden></p>' +
      '<button type="submit" class="btn" id="register-submit">Создать аккаунт</button>' +
      '</form>' +
      '<p class="sub auth-switch"><a href="#" id="auth-to-login">← Ко входу</a></p>'
    );
  }

  // Блокирует кнопку на время запроса, снимает после (в т.ч. при ошибке).
  function withBusyButton(btn, work) {
    btn.disabled = true;
    return work().then(
      function (v) { btn.disabled = false; return v; },
      function (e) { btn.disabled = false; throw e; }
    );
  }

  function wireLoginForm(info) {
    var form = document.getElementById('login-form');
    if (form) {
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var btn = document.getElementById('login-submit');
        setAuthMessage('login-error', '');
        var email = document.getElementById('login-email').value.trim();
        var password = document.getElementById('login-password').value;
        if (!email || !password) {
          setAuthMessage('login-error', 'Введите email и пароль.');
          return;
        }
        withBusyButton(btn, function () { return authLogin(email, password); }).then(function (r) {
          if (r.ok) { boot(); return; }
          setAuthMessage('login-error', r.text);
        });
      });
    }
    var toRegister = document.getElementById('auth-to-register');
    if (toRegister) {
      toRegister.addEventListener('click', function (ev) {
        ev.preventDefault();
        showRegisterView(info);
      });
    }
  }

  function wireRegisterForm(info) {
    document.getElementById('register-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var btn = document.getElementById('register-submit');
      setAuthMessage('register-error', '');
      var email = document.getElementById('register-email').value.trim();
      var password = document.getElementById('register-password').value;
      var password2 = document.getElementById('register-password2').value;
      var name = document.getElementById('register-name').value.trim();
      if (!email) { setAuthMessage('register-error', 'Введите email.'); return; }
      if (password.length < AUTH_MIN_PASSWORD) {
        setAuthMessage('register-error', 'Пароль должен быть не короче ' + AUTH_MIN_PASSWORD + ' символов');
        return;
      }
      if (password !== password2) { setAuthMessage('register-error', 'Пароли не совпадают'); return; }

      withBusyButton(btn, function () {
        return authPostJson('/auth/register', { email: email, password: password, name: name })
          .then(function (r) {
            // Сервер всегда отвечает 202 (и для занятого адреса — чтобы не раскрывать, есть ли он).
            if (r.res.status !== 202) return { ok: false, text: authErrorText(r) };
            return authLogin(email, password).then(function (login) {
              if (login.ok) return login;
              // 202, но вход не прошёл: адрес, скорее всего, уже занят чужим паролем.
              if (login.text === 'неверный email или пароль') {
                return {
                  ok: false,
                  text: 'Не удалось создать аккаунт или войти. Если этот адрес уже зарегистрирован, войдите с его паролем.',
                };
              }
              return login;
            });
          })
          .catch(function (err) {
            return { ok: false, text: 'Не удалось связаться с сервером: ' + err.message };
          });
      }).then(function (r) {
        if (r.ok) { boot(); return; }
        setAuthMessage('register-error', r.text);
      });
    });
    document.getElementById('auth-to-login').addEventListener('click', function (ev) {
      ev.preventDefault();
      showLoginView(info);
    });
  }

  function showLoginView(info) {
    var box = document.getElementById('auth-methods');
    if (!box) return; // ушли с экрана, пока ждали ответ
    box.innerHTML = loginFormHtml(info);
    wireLoginForm(info);
  }

  function showRegisterView(info) {
    var box = document.getElementById('auth-methods');
    if (!box) return;
    box.innerHTML = registerFormHtml();
    wireRegisterForm(info);
  }

  // Общий скелет экрана входа и приглашения: заголовок и пояснение рисуются
  // сразу, способы входа — после GET /auth/methods. Недоступность методов — тот
  // же экран ошибки, что и недоступность /auth/me.
  function renderAuthScreen(title, intro, message) {
    setWide(false);
    chatHide();
    app.innerHTML =
      '<h1>' + escapeHtml(title) + '</h1>' +
      (message ? '<p class="sub" style="color:var(--inc)">' + escapeHtml(message) + '</p>' : '') +
      '<p class="sub">' + escapeHtml(intro) + '</p>' +
      '<div id="auth-methods"><p class="sub">Загрузка…</p></div>';
    fetchAuthMethods()
      .then(function (info) { showLoginView(info); })
      .catch(function (err) {
        if (document.getElementById('auth-methods')) renderError('Не удалось связаться с сервером: ' + err.message);
      });
  }

  // message — необязательное сообщение НАД формой входа (сейчас только
  // "Аккаунт удалён." от wireDeleteAccount ниже, см. её комментарий) —
  // единственный экран, куда пользователь попадает уже без всякой сессии
  // сразу ПОСЛЕ своего же действия, поэтому именно здесь, а не window.alert
  // (тот потребовал бы отдельного клика "ОК" ровно тогда, когда действие
  // уже необратимо завершено).
  function renderLogin(message) {
    renderAuthScreen('Кошельки', 'Войдите, чтобы увидеть свои кошельки.', message);
  }

  // Экран для /join/<token> (см. "Доступ и приглашения" ниже) — тот же набор
  // способов входа, что renderLogin(), но с объясняющим текстом: пользователь мог
  // никогда раньше не открывать это приложение. Сам токен уже отложен в
  // localStorage к моменту вызова (см. boot()) — эта функция только рисует.
  function renderJoinLogin() {
    renderAuthScreen(
      'Приглашение в кошелёк',
      'Вас пригласили в общий кошелёк. Войдите или создайте аккаунт — после входа приглашение ' +
        'примется само, и вы окажетесь внутри.'
    );
  }

  function renderError(message) {
    setWide(false);
    app.innerHTML =
      '<h1>Что-то пошло не так</h1>' +
      '<p class="err">' + escapeHtml(message) + '</p>' +
      '<button type="button" class="btn" id="retry-btn">Обновить</button>';
    document.getElementById('retry-btn').addEventListener('click', boot);
  }

  // Кнопка, не ссылка — раньше это была навигация на server-rendered
  // /admin/users в google-auth (полная перезагрузка страницы, уход из SPA);
  // теперь это ещё один экран ЭТОЙ SPA (см. renderAdmin() ниже) — кнопка
  // на сайдбаре renderReports().
  function adminLinkButtonHtml(user) {
    return user.role === 'admin'
      ? '<button type="button" class="btn btn-secondary" id="admin-link-btn">Список пользователей</button>'
      : '';
  }

  // Аватарка+имя в углу сайдбара "Отчётов" (см. renderReports) — GET
  // /auth/me теперь отдаёт "picture" (URL Google-аватарки, "" если её нет —
  // см. AuthUser::picture в google-auth). Кружок с первой буквой имени —
  // и постоянный фолбэк на "нет аватарки", и то, что покажет onerror
  // <img> (см. wireAvatarFallback), если URL битый/недоступен.
  function userAvatarFallbackHtml(name) {
    var letter = (name || '').trim().charAt(0).toUpperCase() || '?';
    return '<div class="user-avatar-fallback">' + escapeHtml(letter) + '</div>';
  }

  function avatarHtml(user) {
    if (!user.picture) return userAvatarFallbackHtml(user.name);
    return '<img class="user-avatar" id="sidebar-avatar-img" src="' + escapeHtml(user.picture) + '" alt="">';
  }

  // Вызывать сразу после вставки avatarHtml() в DOM — если картинки не было
  // вовсе, id="sidebar-avatar-img" в разметке нет, getElementById просто
  // вернёт null (не ошибка).
  function wireAvatarFallback(user) {
    var img = document.getElementById('sidebar-avatar-img');
    if (!img) return;
    img.addEventListener('error', function () {
      img.outerHTML = userAvatarFallbackHtml(user.name);
    });
  }

  // Экран /admin/users (только Role::Admin, см. кнопку выше) — сшивает два
  // независимых источника по user_id/id:
  //  - GET /admin/users (google-auth) — email/роль/даты входа/сессии;
  //  - POST /api/reports/admin/users/stats (wallet-report) — кошельки/операции/
  //    даты операций/участники леджера, только по id из первого ответа.
  // Два отдельных сервиса, две отдельные базы (см. README wallet-report,
  // "Админ: агрегаты по пользователям...") — сшивание на клиенте вместо
  // похода одного сервиса в базу другого.
  //
  // Последовательно, а не параллельно: статистике нужны id из списка. Раньше
  // оба запроса шли разом, и wallet-report считал по ВСЕМ владельцам леджеров
  // базы — на стенде с данными нагрузочного теста 15,8 с и 1 МБ ради двух
  // строк. Список пользователей отвечает за миллисекунды, так что ожидание
  // на него дешевле.
  //
  // Строки статистики для какого-то id может не быть (пользователь ни разу
  // не синкал и ещё не владеет леджером) — statsByUserId.hasOwnProperty ниже
  // подставляет пустые счётчики, не роняя таблицу. Сбой статистики тоже не
  // роняет таблицу: email/роль важнее и без неё.
  function renderAdmin() {
    app.innerHTML = '<p class="sub">Загрузка…</p>';

    apiFetch('/admin/users', { credentials: 'include' })
      .then(function (res) {
        if (res.status === 401) { renderLogin(); return null; }
        return res.json().then(function (data) {
          if (!res.ok) throw new Error(data && data.error ? data.error : 'HTTP ' + res.status);
          return data;
        });
      })
      .then(function (usersData) {
        if (!usersData) return null; // 401 — renderLogin() уже вызван выше
        var ids = usersData.users.map(function (u) { return u.id; });
        var statsPromise = ids.length === 0 ? Promise.resolve({ users: [] }) :
          apiFetch('/api/reports/admin/users/stats', {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user_ids: ids }),
          })
            .then(function (res) { return res.ok ? res.json() : { users: [] }; })
            .catch(function () { return { users: [] }; });
        return statsPromise.then(function (statsData) { return [usersData, statsData]; });
      })
      .then(function (results) {
        if (!results) return;
        var statsByUserId = {};
        results[1].users.forEach(function (s) { statsByUserId[s.user_id] = s; });

        renderAdminTable(results[0].users.map(function (u) {
          var s = statsByUserId.hasOwnProperty(u.id) ? statsByUserId[u.id] : null;
          u.wallet_count = s ? s.wallet_count : '';
          u.operation_count = s ? s.operation_count : '';
          u.first_operation_date = s ? s.first_operation_date : '';
          u.last_operation_date = s ? s.last_operation_date : '';
          u.member_count = s ? s.member_count : '';
          return u;
        }));
      })
      .catch(function (err) {
        renderError('Не удалось загрузить список пользователей: ' + err.message);
      });
  }

  // "" -> "—" — и для пустых счётчиков (леджера ещё нет), и для timestamp'ов
  // без секунд/микросекунд не заботимся: показываем как прислал сервер,
  // только режем дальше первых 19 символов ("YYYY-MM-DD HH:MM:SS"), не
  // подсовывая пользователю миллисекунды/смещение таймзоны, которые здесь
  // не несут доп. смысла (те же поля — просто "когда" для человека, не
  // значение для расчётов).
  function adminCellText(value) {
    if (!value) return '—';
    return escapeHtml(String(value).slice(0, 19));
  }

  function adminCountText(value) {
    return value === '' || value === undefined ? '—' : escapeHtml(value);
  }

  // Колонки таблицы пользователей — одним списком: и заголовки, и подписи
  // ячеек на телефоне (data-label, см. style.css "Пользователи на телефоне"),
  // и пункты выбора сортировки. cls — роль ячейки в карточке на телефоне:
  // name/email — шапка карточки, minor — скрыта (второстепенное, есть на
  // десктопе), actions — кнопки внизу. sortable: false — колонка не
  // сортируется (кнопки). num — сортировать как числа, а не как текст
  // ("10" после "9", а не перед ним).
  var ADMIN_COLUMNS = [
    { label: 'Email', cls: 'cell-email', cell: function (u) { return escapeHtml(u.email); } },
    { label: 'Имя', cls: 'cell-name', cell: function (u) { return escapeHtml(u.name); } },
    { label: 'Роль', cell: function (u) { return roleBadgeHtml(u.role); } },
    { label: 'Email подтверждён', cls: 'cell-minor', cell: function (u) { return u.email_verified ? 'да' : 'нет'; } },
    { label: 'Регистрация', cls: 'cell-minor', cell: function (u) { return adminCellText(u.created_at); } },
    { label: 'Последний вход', cell: function (u) { return adminCellText(u.last_login_at); } },
    { label: 'Активных сессий', num: true, cell: function (u) { return String(u.active_sessions || 0); } },
    { label: 'Кошельков', num: true, cell: function (u) { return adminCountText(u.wallet_count); } },
    { label: 'Операций', num: true, cell: function (u) { return adminCountText(u.operation_count); } },
    { label: 'Первая операция', cls: 'cell-minor', cell: function (u) { return adminCellText(u.first_operation_date); } },
    { label: 'Последняя операция', cell: function (u) { return adminCellText(u.last_operation_date); } },
    { label: 'Участников леджера', cls: 'cell-minor', num: true, cell: function (u) { return adminCountText(u.member_count); } },
    { label: 'ID', cls: 'cell-minor', cell: function (u) { return '<code>' + escapeHtml(u.id) + '</code>'; } },
    { label: 'Действия', cls: 'cell-actions', sortable: false, cell: function (u) {
      return '<button type="button" class="btn-view-as" data-user-id="' + escapeHtml(u.id) +
        '" data-user-email="' + escapeHtml(u.email) + '">Посмотреть как клиент</button> ' +
        '<button type="button" class="btn-force-logout" data-user-id="' + escapeHtml(u.id) +
        '" data-user-email="' + escapeHtml(u.email) + '">Разлогинить</button>';
    } },
  ];

  function renderAdminTable(users) {
    setWide(true);
    var rows = users
      .map(function (u) {
        return '<tr>' + ADMIN_COLUMNS.map(function (col) {
          return '<td' + (col.cls ? ' class="' + col.cls + '"' : '') +
            ' data-label="' + escapeHtml(col.label) + '">' + col.cell(u) + '</td>';
        }).join('') + '</tr>';
      })
      .join('');

    var headers = ADMIN_COLUMNS.map(function (col) {
      return col.sortable === false ? '<th class="no-sort">' + col.label + '</th>' :
        '<th>' + col.label + '<span class="arrow"></span></th>';
    }).join('');

    // Сортировка на телефоне — выпадающим списком: заголовки там скрыты
    // (карточки вместо строк). Значение — "индекс колонки:направление".
    var sortOptions = '<option value="">Как пришло</option>';
    ADMIN_COLUMNS.forEach(function (col, i) {
      if (col.sortable === false || col.cls === 'cell-minor') return;
      sortOptions += '<option value="' + i + ':asc">' + col.label + ' ↑</option>' +
        '<option value="' + i + ':desc">' + col.label + ' ↓</option>';
    });

    app.innerHTML =
      '<h1>Пользователи</h1>' +
      '<p class="sub">Всего: ' + users.length + '. Клик по заголовку столбца сортирует таблицу.</p>' +
      '<div class="users-sort-mobile"><span>Сортировать:</span>' + pillSelectHtml('users-sort', sortOptions) + '</div>' +
      '<div class="users-table-wrap users-cards-wrap">' +
      '<table class="users" id="users-table">' +
      '<thead><tr>' + headers + '</tr></thead>' +
      '<tbody>' + rows + '</tbody>' +
      '</table>' +
      '</div>' +
      '<button type="button" class="btn btn-secondary" id="admin-back-btn">Назад</button>';

    document.getElementById('admin-back-btn').addEventListener('click', renderReports);

    wireAdminTableSorting();
    wireAdminForceLogout();
    wireAdminViewAs();
  }

  // "Посмотреть как клиент" — переключает viewAsUser (см. её объявление) и
  // открывает "Отчёты" под этим пользователем: renderReports() ничего не
  // знает про режим просмотра сам по себе, весь эффект — в fetchReport()
  // (подмешивает as_user_id) и в баннере viewAsBannerHtml() ниже.
  function wireAdminViewAs() {
    var table = document.getElementById('users-table');
    if (!table) return;

    table.tBodies[0].addEventListener('click', function (ev) {
      var btn = ev.target.closest ? ev.target.closest('.btn-view-as') : null;
      if (!btn) return;

      var id = btn.getAttribute('data-user-id');
      var email = btn.getAttribute('data-user-email');
      viewAsUser = { id: id, email: email };
      renderReports();
    });
  }

  // Сортировка кликом по заголовку (десктоп) или выбором в #users-sort
  // (телефон, заголовки скрыты) — один и тот же sortAdminTable.
  function wireAdminTableSorting() {
    var table = document.getElementById('users-table');
    if (!table) return;
    var headers = table.tHead.rows[0].cells;

    Array.prototype.forEach.call(headers, function (th, colIndex) {
      if (ADMIN_COLUMNS[colIndex].sortable === false) return;
      th.addEventListener('click', function () {
        sortAdminTable(table, colIndex, th.getAttribute('data-order') !== 'asc');
      });
    });

    var select = document.getElementById('users-sort');
    if (select) {
      select.addEventListener('change', function () {
        if (!select.value) return;
        var parts = select.value.split(':');
        sortAdminTable(table, Number(parts[0]), parts[1] === 'asc');
      });
    }
  }

  function sortAdminTable(table, colIndex, ascending) {
    var tbody = table.tBodies[0];
    var headers = table.tHead.rows[0].cells;
    var numeric = !!ADMIN_COLUMNS[colIndex].num;

    Array.prototype.forEach.call(headers, function (other) {
      other.removeAttribute('data-order');
      other.classList.remove('sorted');
      var arrow = other.querySelector('.arrow');
      if (arrow) arrow.textContent = '';
    });
    var th = headers[colIndex];
    th.setAttribute('data-order', ascending ? 'asc' : 'desc');
    th.classList.add('sorted');
    th.querySelector('.arrow').textContent = ascending ? '▲' : '▼';

    // Числа — числами: строкой "10" < "9". "—" (нет данных) — всегда в конце.
    function key(row) {
      var text = row.cells[colIndex].textContent.trim().toLowerCase();
      if (text === '—') return null;
      return numeric ? Number(text) : text;
    }
    var rows = Array.prototype.slice.call(tbody.rows);
    rows.sort(function (rowA, rowB) {
      var a = key(rowA), b = key(rowB);
      if (a === b) return 0;
      if (a === null) return 1;
      if (b === null) return -1;
      var cmp = a < b ? -1 : 1;
      return ascending ? cmp : -cmp;
    });
    rows.forEach(function (row) { tbody.appendChild(row); });
  }

  // Кнопка "Разлогинить" — POST /admin/users/:id/logout (см. admin.cpp),
  // отзывает и access-, и refresh-токен пользователя в Redis разом.
  // Мгновенно только для этого сервиса (см. README google-auth,
  // "Мгновенный logout — только в auth-сервисе") — wallet-api/wallet-gateway
  // про отзыв не узнают, их сессия жива до истечения exp.
  function wireAdminForceLogout() {
    var table = document.getElementById('users-table');
    if (!table) return;

    table.tBodies[0].addEventListener('click', function (ev) {
      var btn = ev.target.closest ? ev.target.closest('.btn-force-logout') : null;
      if (!btn) return;

      var id = btn.getAttribute('data-user-id');
      var email = btn.getAttribute('data-user-email');
      if (!window.confirm('Разлогинить ' + email + '? Текущие сессии (access и refresh) ' +
          'будут отозваны немедленно — в этом сервисе. wallet-api/wallet-gateway узнают ' +
          'об этом только когда access-токен истечёт сам.')) {
        return;
      }

      btn.disabled = true;
      apiFetch('/admin/users/' + encodeURIComponent(id) + '/logout', {
        method: 'POST',
        credentials: 'include',
      })
        .then(function (res) {
          if (res.status === 204) {
            btn.textContent = 'Разлогинен';
          } else {
            btn.disabled = false;
            window.alert('Не получилось (HTTP ' + res.status + ')');
          }
        })
        .catch(function () {
          btn.disabled = false;
          window.alert('Сетевая ошибка');
        });
    });
  }

  // ---------- «Отчёты» → «Иконки» (icons-tab-management) ----------
  // Одна вкладка и для просмотра, и для управления общим набором (раньше
  // управление жило на админском экране под «Списком пользователей»).
  // Выпадающий список «Показать»: «Свои» (иконки кошелька, как в режиме
  // «Посмотреть как клиент»), «Общие» и — только админу вне этого режима —
  // «Чужие» (выбор пользователя, только просмотр). GET /api/reports/icons
  // грузится один раз при открытии «Отчётов» (fetchReport, общий кэш);
  // переключение набора запросов не шлёт.
  var ICON_SIZE = 256; // как хранит телефон (WEBP 256×256, BitmapFactory)
  var ICON_DUP_NAME = 'Общая иконка с таким названием уже есть.';

  var iconsSource = 'user'; // 'user' | 'common' | 'others'; переживает перезапрос
  var iconsData = null;     // {user, common} последнего GET /api/reports/icons
  var iconsUsers = null;    // null — GET /admin/users ещё не грузили
  var iconsOtherUserId = '';
  var iconsOtherSeq = 0;    // отбрасывает ответ про уже не выбранного пользователя

  // Права на запись — тот же признак, что прячет кнопки записи в «Курсах
  // валют»; сервер всё равно проверяет роль в /api/admin/icons*.
  function canManageIcons() {
    return !!currentUser && currentUser.role === 'admin' && !viewAsUser;
  }

  // Иконки крупнее, чем в самих отчётах (.cat-icon, 26px) — здесь это не
  // подпись к операции среди текста, а единственное содержимое экрана,
  // "витрина" для просмотра/сверки, крупная картинка полезнее компактной.
  // opts.editable (только набор «Общие» у админа) — у ячейки data-uuid/
  // data-name и кнопки «Переименовать»/«Удалить»; обработчики —
  // делегированием (wireIconsGridEvents). Без opts — только просмотр.
  function iconGridHtml(icons, opts) {
    if (icons.length === 0) return '<p class="wallet-empty">Иконок нет.</p>';
    var editable = !!(opts && opts.editable);
    return (
      '<div class="icon-admin-grid' + (editable ? ' editable' : '') + '">' +
      icons
        .map(function (i) {
          if (editable) return adminCommonIconCellHtml(i);
          return (
            '<div class="icon-admin-cell">' +
            categoryIconHtml(i.sha256, 'icon-admin-cat-icon') +
            '<div class="icon-admin-name">' + escapeHtml(i.name) + '</div>' +
            '</div>'
          );
        })
        .join('') +
      '</div>'
    );
  }

  function adminCommonIconCellHtml(i) {
    return (
      '<div class="icon-admin-cell" data-uuid="' + escapeAttr(i.uuid) + '" data-name="' + escapeAttr(i.name) + '">' +
      categoryIconHtml(i.sha256, 'icon-admin-cat-icon') +
      '<div class="icon-admin-name">' + escapeHtml(i.name) + '</div>' +
      '<div class="icon-admin-actions">' +
      '<button type="button" class="icon-admin-act" data-act="rename">Переименовать</button>' +
      '<button type="button" class="icon-admin-act danger" data-act="delete">Удалить</button>' +
      '</div>' +
      '<p class="icon-admin-err"></p>' +
      '</div>'
    );
  }

  // Вызов wallet-api для формы/кнопок: 401 — экран входа (null), 204 — {},
  // иначе Error со status и телом (in_use у 409 удаления). Тело ошибки может
  // быть не JSON (HTML 502 от гейтвея) — тогда причина «HTTP <код>».
  function adminIconsApi(method, url, body, contentType) {
    var options = { method: method, credentials: 'include' };
    if (body !== undefined) {
      options.headers = { 'Content-Type': contentType || 'application/json' };
      options.body = contentType ? body : JSON.stringify(body);
    }
    return apiFetch(url, options).then(function (res) {
      if (res.status === 401) {
        renderLogin();
        return null;
      }
      if (res.status === 204) return {};
      return res.json().catch(function () { return null; }).then(function (data) {
        if (!res.ok) {
          var err = new Error(data && data.error ? data.error : 'HTTP ' + res.status);
          err.status = res.status;
          err.body = data || {};
          throw err;
        }
        return data || {};
      });
    });
  }

  function iconsSourceOptionsHtml() {
    var opts = [
      ['user', 'Свои (' + iconsData.user.length + ')'],
      ['common', 'Общие (' + iconsData.common.length + ')'],
    ];
    if (canManageIcons()) opts.push(['others', 'Чужие']);
    return opts
      .map(function (o) {
        return '<option value="' + o[0] + '"' + (o[0] === iconsSource ? ' selected' : '') + '>' + escapeHtml(o[1]) + '</option>';
      })
      .join('');
  }

  // Показывает то, что относится к выбранному набору: форму добавления —
  // только у «Общих», блок выбора пользователя — только у «Чужих», сетку
  // «Своих»/«Общих» — у всех остальных. Новых запросов не шлёт (кроме
  // первого GET /admin/users при первом выборе «Чужих»).
  function applyIconsSource() {
    var others = iconsSource === 'others';
    var form = document.getElementById('icon-add-form');
    if (form) form.hidden = iconsSource !== 'common';
    document.getElementById('icons-others').hidden = !others;
    document.getElementById('icons-grid').hidden = others;
    if (others) loadIconsUsers();
    else renderIconsGrid();
  }

  function renderIconsGrid() {
    var grid = document.getElementById('icons-grid');
    if (!grid || !iconsData) return;
    grid.innerHTML = iconGridHtml(iconsData[iconsSource], {
      editable: iconsSource === 'common' && canManageIcons(),
    });
  }

  // «Чужие»: GET /admin/users — при первом выборе за заход на «Отчёты»
  // (обычному пользователю он вернул бы 403, админу нужен редко).
  function loadIconsUsers() {
    if (iconsUsers) {
      renderIconsUserSelect();
      return;
    }
    var slot = document.getElementById('icons-others-user');
    slot.innerHTML = '<p class="sub">Загрузка…</p>';
    apiJson('/admin/users', { credentials: 'include' })
      .then(function (data) {
        if (!data) return; // 401 — apiJson уже вызвал renderLogin()
        iconsUsers = data.users;
        if (iconsSource === 'others' && document.getElementById('icons-others-user')) renderIconsUserSelect();
      })
      .catch(function (err) {
        var el = document.getElementById('icons-others-user');
        if (el) el.innerHTML = '<p class="err">Не удалось загрузить: ' + escapeHtml(err.message) + '</p>';
      });
  }

  function renderIconsUserSelect() {
    var slot = document.getElementById('icons-others-user');
    if (!slot) return;
    slot.innerHTML =
      '<div class="cur-field"><span>Пользователь</span>' + pillSelectHtml('icons-user-select',
        '<option value="">— выбрать пользователя —</option>' +
        iconsUsers
          .map(function (u) {
            return '<option value="' + escapeHtml(u.id) + '"' + (u.id === iconsOtherUserId ? ' selected' : '') + '>' +
              escapeHtml(u.email) + '</option>';
          })
          .join('')) + '</div>';
    document.getElementById('icons-user-select').addEventListener('change', function (ev) {
      iconsOtherUserId = ev.target.value;
      var seq = ++iconsOtherSeq;
      var resultEl = document.getElementById('icons-others-result');
      if (!iconsOtherUserId) {
        resultEl.innerHTML = '';
        return;
      }
      resultEl.innerHTML = '<p class="sub">Загрузка…</p>';
      // Мимо кэша отчётов и без as_user_id: это собственные иконки выбранного
      // пользователя, а не «глазами клиента».
      apiJson('/api/reports/admin/icons?user_id=' + encodeURIComponent(iconsOtherUserId), { credentials: 'include' })
        .then(function (data) {
          if (seq !== iconsOtherSeq || !data) return; // устарел / 401
          resultEl.innerHTML = iconGridHtml(data.user);
        })
        .catch(function (err) {
          if (seq !== iconsOtherSeq) return;
          resultEl.innerHTML = '<p class="err">Не удалось загрузить: ' + escapeHtml(err.message) + '</p>';
        });
    });
  }

  // После записи (добавление/переименование/удаление): сбросить ключ icons в
  // reportsCache, перезапросить и перерисовать ТОЛЬКО подписи списка «Показать»
  // и сетку — выбранный набор и заполненная форма не сбрасываются.
  function reloadIcons() {
    Object.keys(reportsCache).forEach(function (k) {
      if (k.indexOf('icons?') === 0) delete reportsCache[k];
    });
    return fetchReport('icons', {})
      .then(function (data) {
        if (!data) return; // 401
        iconsData = data;
        var sel = document.getElementById('icons-source');
        if (sel) pillPickerSetOptions('icons-source', iconsSourceOptionsHtml());
        if (iconsSource !== 'others') renderIconsGrid();
      })
      .catch(function (err) {
        var grid = document.getElementById('icons-grid');
        if (grid) grid.innerHTML = '<p class="err">Не удалось загрузить: ' + escapeHtml(err.message) + '</p>';
      });
  }

  // ---------- Редактор круглой обрезки ----------
  // Один <canvas> + Pointer Events, без библиотек (LAN-only, vendor/ не
  // растим). Повторяет Android CircleCropView: затемнение вне круга,
  // minScale — картинка закрывает круг, 8× — максимум, clamp — край картинки
  // не заходит в круг. Все размеры — во внутренних единицах canvas (CROP_VIEW),
  // CSS может его сжать на телефоне: координаты указателя приводятся к ним.
  var CROP_VIEW = 600;     // сторона canvas редактора
  var CROP_R = 280;        // радиус круга
  var CROP_MAX_SIDE = 2048; // длинная сторона рабочей копии
  var CROP_MAX_ZOOM = 8;
  var iconCrop = null;     // {src (canvas), w, h, min, scale, ox, oy}
  var iconCropRaf = 0;
  var iconCropPointers = {}; // pointerId → {x, y}
  var iconCropSeq = 0;

  // Файл → рабочая копия на canvas (длинная сторона ≤ 2048) и стартовое
  // положение. objectURL, а не FileReader/dataURL: фото в 10+ МБ не раздувается
  // в base64-строку. reject — файл не декодируется как изображение.
  function loadIconCrop(file) {
    return new Promise(function (resolve, reject) {
      var url = URL.createObjectURL(file);
      var img = new Image();
      img.onload = function () {
        URL.revokeObjectURL(url);
        var w = img.naturalWidth, h = img.naturalHeight;
        if (!(w > 0 && h > 0)) w = h = 512; // SVG без собственного размера
        var k = Math.min(1, CROP_MAX_SIDE / Math.max(w, h));
        var cw = Math.max(1, Math.round(w * k)), ch = Math.max(1, Math.round(h * k));
        var src = document.createElement('canvas');
        src.width = cw;
        src.height = ch;
        var ctx = src.getContext('2d');
        ctx.imageSmoothingEnabled = true;
        ctx.imageSmoothingQuality = 'high';
        try {
          ctx.drawImage(img, 0, 0, cw, ch);
        } catch (e) {
          reject(e);
          return;
        }
        var min = Math.max(2 * CROP_R / cw, 2 * CROP_R / ch);
        resolve({
          src: src, w: cw, h: ch, min: min, scale: min,
          ox: (CROP_VIEW - cw * min) / 2, oy: (CROP_VIEW - ch * min) / 2,
        });
      };
      img.onerror = function () {
        URL.revokeObjectURL(url);
        reject(new Error('not an image'));
      };
      img.src = url;
    });
  }

  // Круг целиком внутри картинки: ox ∈ [V/2+R−w·s, V/2−R], то же для oy.
  function clampIconCrop(c) {
    var lo = CROP_VIEW / 2 + CROP_R, hi = CROP_VIEW / 2 - CROP_R;
    c.ox = Math.min(hi, Math.max(lo - c.w * c.scale, c.ox));
    c.oy = Math.min(hi, Math.max(lo - c.h * c.scale, c.oy));
  }

  // Масштаб в factor раз вокруг точки (px, py) — точка под пальцем/курсором
  // остаётся на месте.
  function zoomIconCrop(c, factor, px, py) {
    var ns = Math.min(c.min * CROP_MAX_ZOOM, Math.max(c.min, c.scale * factor));
    var f = ns / c.scale;
    c.ox = px - (px - c.ox) * f;
    c.oy = py - (py - c.oy) * f;
    c.scale = ns;
    clampIconCrop(c);
  }

  // Круг редактора → size×size: источник берётся в координатах рабочей копии,
  // а не с экранного canvas (качество не зависит от размера на экране); за
  // кругом alpha 0.
  function drawIconCropOutput(ctx, size, c) {
    var d = 2 * CROP_R / c.scale;
    var sx = (CROP_VIEW / 2 - CROP_R - c.ox) / c.scale;
    var sy = (CROP_VIEW / 2 - CROP_R - c.oy) / c.scale;
    ctx.clearRect(0, 0, size, size);
    ctx.save();
    ctx.beginPath();
    ctx.arc(size / 2, size / 2, size / 2, 0, Math.PI * 2);
    ctx.closePath();
    ctx.clip();
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(c.src, sx, sy, d, d, 0, 0, size, size);
    ctx.restore();
  }

  function drawIconCropEditor() {
    var cv = document.getElementById('icon-crop-canvas');
    var c = iconCrop;
    if (!cv || !c) return;
    var ctx = cv.getContext('2d');
    ctx.clearRect(0, 0, CROP_VIEW, CROP_VIEW);
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(c.src, c.ox, c.oy, c.w * c.scale, c.h * c.scale);
    ctx.fillStyle = 'rgba(32,30,29,0.7)';
    ctx.beginPath();
    ctx.rect(0, 0, CROP_VIEW, CROP_VIEW);
    ctx.moveTo(CROP_VIEW / 2 + CROP_R, CROP_VIEW / 2);
    ctx.arc(CROP_VIEW / 2, CROP_VIEW / 2, CROP_R, 0, Math.PI * 2);
    ctx.fill('evenodd');
    ctx.strokeStyle = 'rgba(255,255,255,0.9)';
    ctx.lineWidth = 3;
    ctx.beginPath();
    ctx.arc(CROP_VIEW / 2, CROP_VIEW / 2, CROP_R, 0, Math.PI * 2);
    ctx.stroke();
  }

  // Превью и ползунок обновляются не чаще кадра: wheel/pointermove приходят
  // пачками.
  function scheduleIconCropDraw() {
    if (iconCropRaf) return;
    iconCropRaf = requestAnimationFrame(function () {
      iconCropRaf = 0;
      var c = iconCrop;
      if (!c) return;
      drawIconCropEditor();
      var pv = document.getElementById('icon-crop-preview');
      if (pv) drawIconCropOutput(pv.getContext('2d'), pv.width, c);
      var zoom = document.getElementById('icon-crop-zoom');
      if (zoom) {
        var t = Math.round(Math.log(c.scale / c.min) / Math.log(CROP_MAX_ZOOM) * 1000);
        if (Math.abs(Number(zoom.value) - t) > 1) zoom.value = String(t);
      }
    });
  }

  // Итог для отправки: 256×256, WEBP 0.9; браузер без WEBP-кодировщика
  // (Safari) отдаёт из toBlob PNG — уходит он.
  function iconCropToBlob(c) {
    return new Promise(function (resolve, reject) {
      var canvas = document.createElement('canvas');
      canvas.width = ICON_SIZE;
      canvas.height = ICON_SIZE;
      try {
        drawIconCropOutput(canvas.getContext('2d'), ICON_SIZE, c);
      } catch (e) {
        reject(e);
        return;
      }
      canvas.toBlob(function (blob) {
        if (blob) resolve(blob);
        else reject(new Error('canvas.toBlob'));
      }, 'image/webp', 0.9);
    });
  }

  function wireIconCropInput() {
    var cv = document.getElementById('icon-crop-canvas');
    var zoom = document.getElementById('icon-crop-zoom');

    function point(ev) {
      var r = cv.getBoundingClientRect();
      var k = CROP_VIEW / r.width;
      return { x: (ev.clientX - r.left) * k, y: (ev.clientY - r.top) * k };
    }

    cv.addEventListener('pointerdown', function (ev) {
      if (!iconCrop) return;
      try { cv.setPointerCapture(ev.pointerId); } catch (e) { /* не критично */ }
      iconCropPointers[ev.pointerId] = point(ev);
      ev.preventDefault();
    });
    cv.addEventListener('pointermove', function (ev) {
      var c = iconCrop;
      var prev = iconCropPointers[ev.pointerId];
      if (!c || !prev) return;
      var p = point(ev);
      var ids = Object.keys(iconCropPointers);
      if (ids.length >= 2) {
        // Щипок: две первые точки; масштаб вокруг прежней середины, затем
        // сдвиг на смещение середины.
        var other = iconCropPointers[ids[0] === String(ev.pointerId) ? ids[1] : ids[0]];
        var pm = { x: (prev.x + other.x) / 2, y: (prev.y + other.y) / 2 };
        var nm = { x: (p.x + other.x) / 2, y: (p.y + other.y) / 2 };
        var d0 = Math.hypot(prev.x - other.x, prev.y - other.y);
        var d1 = Math.hypot(p.x - other.x, p.y - other.y);
        if (d0 > 0) zoomIconCrop(c, d1 / d0, pm.x, pm.y);
        c.ox += nm.x - pm.x;
        c.oy += nm.y - pm.y;
      } else {
        c.ox += p.x - prev.x;
        c.oy += p.y - prev.y;
      }
      clampIconCrop(c);
      iconCropPointers[ev.pointerId] = p;
      scheduleIconCropDraw();
    });
    function release(ev) { delete iconCropPointers[ev.pointerId]; }
    cv.addEventListener('pointerup', release);
    cv.addEventListener('pointercancel', release);
    // passive: false — иначе preventDefault не удержит прокрутку страницы.
    cv.addEventListener('wheel', function (ev) {
      var c = iconCrop;
      if (!c) return;
      ev.preventDefault();
      var dy = ev.deltaY * (ev.deltaMode === 1 ? 16 : ev.deltaMode === 2 ? 100 : 1);
      var p = point(ev);
      zoomIconCrop(c, Math.exp(-dy * 0.0015), p.x, p.y);
      scheduleIconCropDraw();
    }, { passive: false });
    // Ползунок «Масштаб» — вокруг центра круга (центр видимой области
    // сохраняется), от «закрывает круг» (0) до 8× (1000).
    zoom.addEventListener('input', function () {
      var c = iconCrop;
      if (!c) return;
      var target = c.min * Math.pow(CROP_MAX_ZOOM, Number(zoom.value) / 1000);
      zoomIconCrop(c, target / c.scale, CROP_VIEW / 2, CROP_VIEW / 2);
      scheduleIconCropDraw();
    });
  }

  // ---------- Форма «Добавить иконку» ----------
  // Набор ведёт администратор здесь; телефоны его только скачивают
  // (GET /sync/pull, поток справочников). Ручки — wallet-api,
  // /api/admin/icons* (раздел иконок админа в его openapi.yaml), байты
  // картинки — заранее через POST /sync/blobs. Просмотр — wallet-report.
  function iconAddFormHtml() {
    return (
      '<form class="icon-add-form" id="icon-add-form" novalidate hidden>' +
      '<h3>Добавить иконку</h3>' +
      '<label class="cur-field icon-add-file">Картинка<input type="file" id="icon-add-file" accept="image/*"></label>' +
      '<div class="icon-crop" id="icon-crop" hidden>' +
      '<canvas class="icon-crop-canvas" id="icon-crop-canvas" width="' + CROP_VIEW + '" height="' + CROP_VIEW + '"></canvas>' +
      '<div class="icon-crop-side">' +
      '<canvas class="icon-crop-preview" id="icon-crop-preview" width="128" height="128"></canvas>' +
      '<label class="icon-crop-zoom">Масштаб<input type="range" id="icon-crop-zoom" min="0" max="1000" value="0"></label>' +
      '<p class="sub icon-crop-hint">Тяните картинку; колесо мыши, щипок или ползунок меняют масштаб.</p>' +
      '</div>' +
      '</div>' +
      '<div class="icon-add-row">' +
      '<label class="cur-field">Название<input type="text" id="icon-add-name" maxlength="64" autocomplete="off"></label>' +
      '<div class="cur-field"><span>Тип</span>' + pillSelectHtml('icon-add-type',
        '<option value="0">Категория</option><option value="1">Флаг</option>') + '</div>' +
      '<div class="cur-field"><span>Куда добавить</span>' + pillSelectHtml('icon-add-target',
        '<option value="common">Общие</option>') + '</div>' +
      '<button type="submit" class="btn" id="icon-add-btn">Добавить</button>' +
      '</div>' +
      '<p class="err icon-add-err" id="icon-add-err"></p>' +
      '</form>'
    );
  }

  function wireIconAddForm() {
    var form = document.getElementById('icon-add-form');
    var fileInput = document.getElementById('icon-add-file');
    var cropEl = document.getElementById('icon-crop');
    var nameInput = document.getElementById('icon-add-name');
    var typeSelect = document.getElementById('icon-add-type');
    var btn = document.getElementById('icon-add-btn');
    var errEl = document.getElementById('icon-add-err');
    iconCrop = null;
    iconCropPointers = {};
    wireIconCropInput();

    fileInput.addEventListener('change', function () {
      var file = fileInput.files && fileInput.files[0];
      var seq = ++iconCropSeq;
      errEl.textContent = '';
      iconCrop = null;
      cropEl.hidden = true;
      if (!file) return;
      loadIconCrop(file).then(
        function (c) {
          if (seq !== iconCropSeq) return; // выбрали другой файл
          iconCrop = c;
          cropEl.hidden = false;
          document.getElementById('icon-crop-zoom').value = '0';
          scheduleIconCropDraw();
        },
        function () {
          if (seq === iconCropSeq) errEl.textContent = 'Не удалось прочитать картинку.';
        }
      );
    });

    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      if (btn.disabled) return;
      var name = nameInput.value.trim();
      var crop = iconCrop;
      if (!crop || !name) {
        errEl.textContent = fileInput.files && fileInput.files[0] && !crop && name
          ? 'Не удалось прочитать картинку.'
          : 'Выберите картинку и введите название.';
        return;
      }
      errEl.textContent = '';
      btn.disabled = true;
      btn.textContent = 'Добавление…';
      function done() {
        btn.disabled = false;
        btn.textContent = 'Добавить';
      }

      iconCropToBlob(crop)
        .catch(function () {
          var e = new Error('Не удалось подготовить картинку.');
          e.local = true;
          throw e;
        })
        .then(function (blob) {
          return adminIconsApi('POST', '/sync/blobs', blob, 'application/octet-stream');
        })
        .then(function (blobData) {
          if (!blobData) return null; // 401
          return adminIconsApi('POST', '/api/admin/icons', {
            name: name,
            icon_type: Number(typeSelect.value),
            content_sha256: blobData.sha256,
          });
        })
        .then(function (created) {
          done();
          if (!created) return; // 401 — экран входа уже показан
          form.reset();
          iconCrop = null;
          iconCropSeq++;
          cropEl.hidden = true;
          iconsSource = 'common'; // после добавления показать «Общие»
          return reloadIcons().then(applyIconsSource);
        })
        .catch(function (err) {
          // Форма и положение обрезки не трогаются — можно поправить и повторить.
          done();
          if (err.local) errEl.textContent = err.message;
          else if (err.status === 409) errEl.textContent = ICON_DUP_NAME;
          else errEl.textContent = 'Не удалось: ' + err.message;
        });
    });
  }

  // ---------- Переименование и удаление общих иконок ----------
  function adminIconCellError(cell, text) {
    var el = cell.querySelector('.icon-admin-err');
    if (el) el.textContent = text;
  }

  function startAdminIconRename(cell) {
    if (cell.classList.contains('editing')) return;
    cell.classList.add('editing');
    adminIconCellError(cell, '');
    var nameEl = cell.querySelector('.icon-admin-name');
    var actions = cell.querySelector('.icon-admin-actions');
    nameEl.innerHTML = '<input type="text" class="icon-admin-rename-input" maxlength="64" value="' +
      escapeAttr(cell.getAttribute('data-name')) + '">';
    actions.innerHTML =
      '<button type="button" class="icon-admin-act" data-act="save">Сохранить</button>' +
      '<button type="button" class="icon-admin-act" data-act="cancel">Отмена</button>';
    var input = nameEl.querySelector('input');
    input.focus();
    input.select();
  }

  function cancelAdminIconRename(cell) {
    cell.classList.remove('editing');
    adminIconCellError(cell, '');
    cell.querySelector('.icon-admin-name').textContent = cell.getAttribute('data-name');
    cell.querySelector('.icon-admin-actions').innerHTML =
      '<button type="button" class="icon-admin-act" data-act="rename">Переименовать</button>' +
      '<button type="button" class="icon-admin-act danger" data-act="delete">Удалить</button>';
  }

  function saveAdminIconRename(cell) {
    var input = cell.querySelector('.icon-admin-rename-input');
    var name = input.value.trim();
    if (name === cell.getAttribute('data-name')) {
      cancelAdminIconRename(cell);
      return;
    }
    var buttons = cell.querySelectorAll('.icon-admin-act');
    function setBusy(busy) {
      Array.prototype.forEach.call(buttons, function (b) { b.disabled = busy; });
    }
    adminIconCellError(cell, '');
    setBusy(true);
    adminIconsApi('PATCH', '/api/admin/icons/' + encodeURIComponent(cell.getAttribute('data-uuid')), { name: name })
      .then(function (data) {
        if (!data) return; // 401
        return reloadIcons();
      })
      .catch(function (err) {
        setBusy(false);
        adminIconCellError(cell, err.status === 409 ? ICON_DUP_NAME : 'Не удалось: ' + err.message);
        input.focus();
      });
  }

  function deleteAdminIcon(cell, btn) {
    var name = cell.getAttribute('data-name');
    if (!window.confirm('Удалить общую иконку «' + name + '»? Она пропадёт с телефонов при синхронизации.')) return;
    adminIconCellError(cell, '');
    btn.disabled = true;
    adminIconsApi('DELETE', '/api/admin/icons/' + encodeURIComponent(cell.getAttribute('data-uuid')))
      .then(function (data) {
        if (!data) return; // 401
        return reloadIcons();
      })
      .catch(function (err) {
        btn.disabled = false;
        if (err.status === 409) {
          var n = err.body && err.body.in_use != null ? ' (' + err.body.in_use + ')' : '';
          adminIconCellError(cell, 'Иконка используется' + n + ' — удалить нельзя.');
        } else {
          adminIconCellError(cell, 'Не удалось: ' + err.message);
        }
      });
  }

  // Один раз на контейнер #icons-grid: его содержимое (reloadIcons/
  // renderIconsGrid) меняется, сам элемент — нет.
  function wireIconsGridEvents() {
    var root = document.getElementById('icons-grid');
    root.addEventListener('click', function (ev) {
      var btn = ev.target.closest ? ev.target.closest('.icon-admin-act') : null;
      if (!btn || btn.disabled) return;
      var cell = btn.closest('.icon-admin-cell');
      var act = btn.getAttribute('data-act');
      if (act === 'rename') startAdminIconRename(cell);
      else if (act === 'cancel') cancelAdminIconRename(cell);
      else if (act === 'save') saveAdminIconRename(cell);
      else if (act === 'delete') deleteAdminIcon(cell, btn);
    });
    root.addEventListener('keydown', function (ev) {
      if (!ev.target.classList || !ev.target.classList.contains('icon-admin-rename-input')) return;
      var cell = ev.target.closest('.icon-admin-cell');
      if (ev.key === 'Enter') {
        ev.preventDefault();
        var save = cell.querySelector('[data-act="save"]');
        if (save && !save.disabled) saveAdminIconRename(cell);
      } else if (ev.key === 'Escape') {
        cancelAdminIconRename(cell);
      }
    });
  }

  // Вкладка «Иконки» в «Отчётах» (view 'icons'): GET /api/reports/icons через
  // fetchReport — с as_user_id в режиме "Посмотреть как клиент" и тем же
  // кэшем "до кнопки Обновить". Не зависит от периода/валюты — грузится один
  // раз при открытии "Отчётов", как "Курсы валют" и "Доступ".
  function refreshIcons() {
    var root = document.getElementById('icons-root');
    fetchReport('icons', {})
      .then(function (data) {
        if (!data) return; // 401 — fetchReport уже вызвал renderLogin()
        iconsData = data;
        iconsUsers = null; // новый заход — список пользователей заново и лениво
        iconsOtherUserId = '';
        iconsOtherSeq++;
        if (iconsSource === 'others' && !canManageIcons()) iconsSource = 'user';
        root.innerHTML =
          '<div class="icons-controls"><div class="cur-field"><span>Показать</span>' +
          pillSelectHtml('icons-source', iconsSourceOptionsHtml()) + '</div></div>' +
          '<div id="icons-others" hidden>' +
          '<div class="icons-controls" id="icons-others-user"></div>' +
          '<div id="icons-others-result"></div>' +
          '</div>' +
          (canManageIcons() ? iconAddFormHtml() : '') +
          '<div id="icons-grid"></div>';
        document.getElementById('icons-source').addEventListener('change', function (ev) {
          iconsSource = ev.target.value;
          applyIconsSource();
        });
        wireIconsGridEvents();
        if (canManageIcons()) wireIconAddForm();
        applyIconsSource();
      })
      .catch(function (err) {
        root.innerHTML = '<p class="err">Не удалось загрузить иконки: ' + escapeHtml(err.message) + '</p>';
      });
  }

  // "Устройства" (self-service, доступен всем, не только admin) —
  // GET/POST /auth/devices* (google-auth, см. его README, "Устройства").
  // В отличие от /admin/users (renderAdmin выше) — управляет только СВОИМИ
  // сессиями, не чужими. Мобильные сессии здесь уже не дублируются (сервер
  // схлопывает повторный вход того же device_id на самом выпуске токенов,
  // см. auth::issue_tokens) — эта страница ничего не группирует сама.
  //
  // Раньше был отдельным экраном верхнего уровня (свой back-button на
  // demo-CRUD "Кошельков") — переехал в "Настройки" (renderSettings ниже,
  // по прямому запросу 2026-09-11 — "Кошельки" убраны целиком). Рисует НЕ
  // в app.innerHTML, а в #settings-devices — секцию, которую уже вставила
  // renderSettings().
  function loadSettingsDevices() {
    apiFetch('/auth/devices', { credentials: 'include' })
      .then(function (res) {
        if (res.status === 401) {
          renderLogin();
          return null;
        }
        return res.json().then(function (data) {
          if (!res.ok) throw new Error(data && data.error ? data.error : 'HTTP ' + res.status);
          return data;
        });
      })
      .then(function (data) {
        if (!data) return;
        renderSettingsDevicesTable(data.devices);
      })
      .catch(function (err) {
        var container = document.getElementById('settings-devices-table');
        if (container) container.innerHTML = reportsErrorHtml('Не удалось загрузить список устройств: ' + err.message);
      });
  }

  // "Доступ и приглашения → Telegram-бот" (org/docs/TODO_telegram_bot.md,
  // шаг 7; была в "Настройках", перенесена 2026-09-29). Статус — связки
  // Telegram ↔ пользователь в google-auth: GET /auth/telegram/links,
  // отключение — DELETE /auth/telegram/links/{tg_user_id}
  // (org/docs/TODO_telegram_tokens.md, шаг 7). Сессией устройства бот больше
  // не является — в "Настройках → Устройства" его нет.
  //
  // Подключение: POST /auth/telegram/link-code (google-auth) → одноразовая
  // ссылка t.me/<бот>?start=<код> с TTL (по умолчанию 10 минут). Показываем
  // её кнопкой и QR-кодом (веб обычно на компьютере, Telegram — на
  // телефоне), затем опрашиваем связки, пока не появится НОВАЯ (пара
  // tg_user_id + created_at, которой не было в момент выдачи кода: повторное
  // подключение того же Telegram меняет created_at), или пока ссылка не
  // истечёт.
  var telegramLink = null; // {deepLink, expiresAt, knownKeys} — пока ссылка выдана и не использована
  var telegramPollTimer = null;
  var telegramJustLinked = false;

  function stopTelegramPoll() {
    if (telegramPollTimer) clearInterval(telegramPollTimer);
    telegramPollTimer = null;
  }

  function telegramLinkKey(l) {
    return l.tg_user_id + '|' + l.created_at;
  }

  function refreshTelegram() {
    var container = document.getElementById('telegram-root');
    if (!container) return;
    apiJson('/auth/telegram/links', { credentials: 'include' })
      .then(function (data) {
        if (data) renderTelegram(data.links || []);
      })
      .catch(function (err) {
        var c = document.getElementById('telegram-root');
        if (c) c.innerHTML = reportsErrorHtml('Не удалось узнать, подключён ли Telegram: ' + err.message);
      });
  }

  function renderTelegram(linked) {
    var container = document.getElementById('telegram-root');
    if (!container) return; // ушли с "Отчётов" (например, в "Настройки")

    var html = '';
    if (telegramJustLinked) {
      html += '<p class="telegram-ok">Готово — бот подключён. Напишите ему /help.</p>';
    }
    if (linked.length) {
      html += '<table class="users" id="telegram-table"><tbody>' +
        linked.map(function (l) {
          return '<tr><td>' + escapeHtml(l.name || 'Telegram') + '</td>' +
            '<td><span class="sub-id">с ' + escapeHtml(accessDate(l.created_at)) + '</span></td>' +
            '<td><button type="button" class="btn-force-logout" data-tg-user-id="' +
            escapeHtml(l.tg_user_id) + '">Отключить</button></td></tr>';
        }).join('') +
        '</tbody></table>' +
        '<button type="button" class="btn btn-secondary" id="telegram-link-btn">Подключить другой Telegram</button>';
    } else {
      html += '<p class="sub">Бот не подключён.</p>' +
        '<button type="button" class="btn" id="telegram-link-btn">Подключить Telegram</button>';
    }
    html += '<div id="telegram-link-box"></div>';
    container.innerHTML = html;

    document.getElementById('telegram-link-btn').addEventListener('click', function () {
      requestTelegramLink(linked);
    });
    var table = document.getElementById('telegram-table');
    if (table) table.addEventListener('click', onTelegramUnlinkClick);
    renderTelegramLinkBox();
  }

  function requestTelegramLink(linkedNow) {
    var btn = document.getElementById('telegram-link-btn');
    if (btn) btn.disabled = true;
    telegramJustLinked = false;
    apiFetch('/auth/telegram/link-code', { method: 'POST', credentials: 'include' })
      .then(function (res) {
        if (res.status === 401) {
          renderLogin();
          return null;
        }
        return res.json().then(function (data) {
          if (res.status === 503) throw new Error('бот на сервере ещё не настроен');
          if (!res.ok) throw new Error(data && data.error ? data.error : 'HTTP ' + res.status);
          return data;
        });
      })
      .then(function (data) {
        if (!data) return;
        telegramLink = {
          deepLink: data.deep_link,
          expiresAt: Date.now() + (data.expires_in || 600) * 1000,
          knownKeys: linkedNow.map(telegramLinkKey),
        };
        renderTelegramLinkBox();
        startTelegramPoll();
      })
      .catch(function (err) {
        var box = document.getElementById('telegram-link-box');
        if (box) box.innerHTML = reportsErrorHtml('Не удалось получить ссылку: ' + err.message);
      })
      .then(function () {
        var b = document.getElementById('telegram-link-btn');
        if (b) b.disabled = false;
      });
  }

  function telegramQrSvg(text) {
    if (typeof window.qrcode !== 'function') return ''; // библиотека не загрузилась — остаётся ссылка
    var qr = window.qrcode(0, 'M'); // 0 — размер по длине текста
    qr.addData(text);
    qr.make();
    return qr.createSvgTag({ cellSize: 4, margin: 16, scalable: true, alt: 'QR-код ссылки подключения' });
  }

  function renderTelegramLinkBox() {
    var box = document.getElementById('telegram-link-box');
    if (!box) return;
    if (!telegramLink) {
      box.innerHTML = '';
      return;
    }
    if (Date.now() >= telegramLink.expiresAt) {
      telegramLink = null;
      stopTelegramPoll();
      box.innerHTML = '<p class="sub">Ссылка истекла — нажмите «Подключить», чтобы получить новую.</p>';
      return;
    }
    var until = new Date(telegramLink.expiresAt);
    var hh = String(until.getHours()).padStart(2, '0');
    var mm = String(until.getMinutes()).padStart(2, '0');
    box.innerHTML =
      '<div class="telegram-link">' +
      '<div class="telegram-qr">' + telegramQrSvg(telegramLink.deepLink) + '</div>' +
      '<div class="telegram-link-text">' +
      '<p>Отсканируйте QR-код камерой телефона или откройте ссылку там, где установлен Telegram, ' +
      'и нажмите в боте «Запустить» (Start).</p>' +
      '<p><a class="btn" href="' + escapeHtml(telegramLink.deepLink) + '" target="_blank" rel="noopener">' +
      'Открыть в Telegram</a></p>' +
      '<p class="sub">Ссылка одноразовая, действует до ' + hh + ':' + mm + '. Не пересылайте её: ' +
      'кто откроет её первым, тот и получит доступ к вашему кошельку через бота.</p>' +
      '<p class="sub">Ждём подключения…</p>' +
      '</div></div>';
    // Вернулись в "Настройки" с ещё живой ссылкой — опрос к этому моменту
    // уже остановился сам (контейнера не было), запускаем снова.
    if (!telegramPollTimer) startTelegramPoll();
  }

  function startTelegramPoll() {
    stopTelegramPoll();
    telegramPollTimer = setInterval(function () {
      if (!document.getElementById('telegram-root') || !telegramLink) {
        stopTelegramPoll(); // ушли с "Отчётов" или ссылка уже неактуальна
        return;
      }
      if (Date.now() >= telegramLink.expiresAt) {
        renderTelegramLinkBox(); // покажет "истекла" и остановит опрос
        return;
      }
      apiFetch('/auth/telegram/links', { credentials: 'include' })
        .then(function (res) { return res.ok ? res.json() : null; })
        .then(function (data) {
          if (!data || !telegramLink) return;
          var known = telegramLink.knownKeys;
          var links = data.links || [];
          var fresh = links.some(function (l) { return known.indexOf(telegramLinkKey(l)) < 0; });
          if (!fresh) return;
          telegramLink = null;
          telegramJustLinked = true;
          stopTelegramPoll();
          renderTelegram(links);
        })
        .catch(function () { /* сеть мигнула — следующий тик попробует снова */ });
    }, 3000);
  }

  // "Отключить" — удаление связки в google-auth: бот больше не получит
  // токенов для этого пользователя (уже выданный живёт ≤ 5 минут) и на
  // следующей команде попросит подключиться заново.
  function onTelegramUnlinkClick(ev) {
    var btn = ev.target.closest ? ev.target.closest('.btn-force-logout') : null;
    if (!btn) return;
    if (!window.confirm('Отключить Telegram-бота? Он перестанет видеть ваш кошелёк и записывать траты.')) {
      return;
    }
    btn.disabled = true;
    telegramJustLinked = false;
    apiFetch('/auth/telegram/links/' + encodeURIComponent(btn.getAttribute('data-tg-user-id')), {
      method: 'DELETE',
      credentials: 'include',
    })
      .then(function (res) {
        if (res.status === 401) {
          renderLogin();
          return;
        }
        if (res.status === 204) {
          refreshTelegram();
          return;
        }
        return res.json().then(function (data) {
          throw new Error(data && data.error ? data.error : 'HTTP ' + res.status);
        });
      })
      .catch(function (err) {
        btn.disabled = false;
        window.alert('Не удалось отключить: ' + err.message);
      });
  }

  // MCP-токены (google-auth add-mcp-personal-tokens) — те же сессии
  // устройств, platform "mcp", device_name — имя токена. last_used_at/
  // expires_at google-auth отдаёт для всех сессий (null — неизвестно), здесь
  // они под меткой в "Статусе", в местном поясе (formatLocalDateTime).
  function deviceRowHtml(d) {
    var name = d.device_name ? escapeHtml(d.device_name) : (d.platform ? '(без имени)' : 'Браузер');
    var platform = d.platform === 'mcp' ? 'MCP-клиент' : (d.platform ? escapeHtml(d.platform) : '—');
    var status = d.is_current ? '<span class="badge ok">Текущее</span>' : '';
    if (d.last_used_at) {
      status += '<div class="device-when">Использовался ' + escapeHtml(formatLocalDateTime(d.last_used_at, true)) + '</div>';
    }
    if (d.expires_at) {
      status += '<div class="device-when">Действует до ' + escapeHtml(formatLocalDateTime(d.expires_at, false)) + '</div>';
    }
    var action = d.is_current
      ? '<span class="sub-id">выйдите через «Выйти»</span>'
      : '<button type="button" class="btn-force-logout" data-token-hash="' +
        escapeHtml(d.token_hash) + '" data-platform="' + escapeHtml(d.platform || '') +
        '" data-name="' + escapeAttr(d.device_name || '') + '">Отозвать</button>';
    return (
      '<tr' + (d.is_current ? ' class="device-current"' : '') + '>' +
      '<td>' + name + '</td>' +
      '<td>' + platform + '</td>' +
      '<td>' + status + '</td>' +
      '<td>' + action + '</td>' +
      '</tr>'
    );
  }

  // Рисует в #settings-devices-table, не в #settings-devices целиком: рядом
  // живёт #mcp-token-box (форма/показ MCP-токена), и перечитывание списка
  // (после отзыва, после «Готово») не должно стирать открытую форму.
  function renderSettingsDevicesTable(deviceList) {
    var container = document.getElementById('settings-devices-table');
    if (!container) return; // ушли с "Настроек" раньше, чем пришёл ответ
    var rows = deviceList.map(deviceRowHtml).join('');
    var othersCount = deviceList.filter(function (d) { return !d.is_current; }).length;

    container.innerHTML =
      (othersCount > 0
        ? '<button type="button" class="btn btn-secondary" id="devices-revoke-others-btn">' +
          'Закрыть все, кроме текущей (' + othersCount + ')</button>'
        : '') +
      '<div class="users-table-wrap">' +
      '<table class="users" id="devices-table">' +
      '<thead><tr><th>Устройство</th><th>Платформа</th><th>Статус</th><th>Действия</th></tr></thead>' +
      '<tbody>' + rows + '</tbody>' +
      '</table>' +
      '</div>';

    if (othersCount > 0) {
      document.getElementById('devices-revoke-others-btn').addEventListener('click', wireRevokeOthers);
    }
    wireRevokeOneDevice();
  }

  // Кнопка "Отозвать" в строке — POST /auth/devices/revoke {token_hash}.
  // Текущая сессия не несёт эту кнопку вообще (см. deviceRowHtml), поэтому
  // здесь не нужно отдельно её исключать.
  function wireRevokeOneDevice() {
    var table = document.getElementById('devices-table');
    if (!table) return;

    table.tBodies[0].addEventListener('click', function (ev) {
      var btn = ev.target.closest ? ev.target.closest('.btn-force-logout') : null;
      if (!btn) return;
      var tokenHash = btn.getAttribute('data-token-hash');

      // MCP: "5 минут" — срок JWT обмена (exp = 300 с, google-auth
      // add-mcp-personal-tokens), который wallet-mcp кеширует до exp.
      var question = btn.getAttribute('data-platform') === 'mcp'
        ? 'Отозвать MCP-токен «' + (btn.getAttribute('data-name') || '(без имени)') + '»? ' +
          'Клиент потеряет доступ к кошельку в течение 5 минут.'
        : 'Отозвать эту сессию? Устройство перестанет продлевать вход ' +
          'на нём, а его текущий доступ к этому сайту прервётся сразу — но доступ к ' +
          'кошелькам/отчётам ещё до 15 минут (см. README google-auth).';
      if (!window.confirm(question)) {
        return;
      }

      btn.disabled = true;
      apiFetch('/auth/devices/revoke', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token_hash: tokenHash }),
      })
        .then(function (res) {
          if (res.status === 401) {
            renderLogin();
            return;
          }
          if (res.status === 204) {
            loadSettingsDevices(); // перечитать список — эта строка исчезнет
            return;
          }
          return res.json().then(function (data) {
            throw new Error(data && data.error ? data.error : 'HTTP ' + res.status);
          });
        })
        .catch(function (err) {
          btn.disabled = false;
          window.alert('Не удалось отозвать: ' + err.message);
        });
    });
  }

  // Кнопка "Закрыть все, кроме текущей" — POST /auth/devices/revoke-others.
  function wireRevokeOthers() {
    var btn = document.getElementById('devices-revoke-others-btn');
    if (!window.confirm('Закрыть все остальные сессии? Все устройства, кроме этого, ' +
        'перестанут продлевать вход, а MCP-клиенты (например, LM Studio) потеряют ' +
        'доступ к кошельку.')) {
      return;
    }

    btn.disabled = true;
    apiFetch('/auth/devices/revoke-others', { method: 'POST', credentials: 'include' })
      .then(function (res) {
        if (res.status === 401) {
          renderLogin();
          return null;
        }
        return res.json().then(function (data) {
          if (!res.ok) throw new Error(data && data.error ? data.error : 'HTTP ' + res.status);
          return data;
        });
      })
      .then(function (data) {
        if (!data) return;
        loadSettingsDevices(); // перечитать — остальные строки исчезнут
      })
      .catch(function (err) {
        btn.disabled = false;
        window.alert('Не удалось закрыть остальные сессии: ' + err.message);
      });
  }

  // "Подключить MCP-клиент" (add-mcp-tokens-ui) — POST /auth/mcp-tokens
  // (google-auth add-mcp-personal-tokens, см. его openapi.yaml). Блок в
  // потоке #mcp-token-box в начале #settings-devices, по образцу
  // telegram-link-box, без модалки. Режим — null (кнопка) / 'form' / 'shown'.
  //
  // Сам токен НЕ хранится в переменных замыкания: он приходит в ответе,
  // сразу уходит в два <textarea readonly> и больше нигде не живёт — ни в
  // localStorage/sessionStorage, ни в адресе, ни в console. «Готово» или уход
  // с "Настроек" (renderSettings/любой другой экран перерисовывают app) —
  // и DOM с токеном исчезает, показать его снова нельзя.
  var mcpBoxMode = null;
  var mcpIssueSeq = 0; // ответ на выпуск, пришедший после ухода/повторного входа, не рисуется

  function mcpConfigText(token) {
    // Формат mcp.json LM Studio (https://lmstudio.ai/docs/app/mcp): удалённый
    // сервер — url + headers. Адрес — этот же контур (location.origin), / в
    // конце обязателен: гейтвей проксирует /api/mcp/.
    return JSON.stringify({
      mcpServers: {
        wallet: {
          url: location.origin + '/api/mcp/',
          headers: { Authorization: 'Bearer ' + token },
        },
      },
    }, null, 2);
  }

  function renderMcpTokenBox() {
    var box = document.getElementById('mcp-token-box');
    if (!box) return;
    if (mcpBoxMode === 'form') {
      box.innerHTML =
        '<div class="mcp-token-form">' +
        '<label class="mcp-field"><span>Название</span>' +
        '<input type="text" id="mcp-token-name" maxlength="64" placeholder="LM Studio дома" autocomplete="off"></label>' +
        '<p class="mcp-hint-err" id="mcp-token-name-err"></p>' +
        '<div class="mcp-token-buttons">' +
        '<button type="button" class="btn" id="mcp-token-issue-btn">Выпустить токен</button>' +
        '<button type="button" class="btn btn-secondary" id="mcp-token-cancel-btn">Отмена</button>' +
        '</div>' +
        '<p class="mcp-hint-err" id="mcp-token-error"></p>' +
        '</div>';
      var input = document.getElementById('mcp-token-name');
      input.focus();
      input.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') issueMcpToken();
      });
      document.getElementById('mcp-token-issue-btn').addEventListener('click', issueMcpToken);
      document.getElementById('mcp-token-cancel-btn').addEventListener('click', function () {
        mcpBoxMode = null;
        mcpIssueSeq++;
        renderMcpTokenBox();
      });
      return;
    }
    // null; режим 'shown' рисует showMcpToken — здесь его не перерисовать: токена уже нет.
    mcpBoxMode = null;
    box.innerHTML = '<button type="button" class="btn btn-secondary mcp-connect-btn" id="mcp-connect-btn">' +
      'Подключить MCP-клиент</button>';
    document.getElementById('mcp-connect-btn').addEventListener('click', function () {
      mcpBoxMode = 'form';
      renderMcpTokenBox();
    });
  }

  function issueMcpToken() {
    var input = document.getElementById('mcp-token-name');
    var btn = document.getElementById('mcp-token-issue-btn');
    var nameErr = document.getElementById('mcp-token-name-err');
    var formErr = document.getElementById('mcp-token-error');
    if (!input || !btn || btn.disabled) return;
    var name = input.value.trim();
    nameErr.textContent = '';
    formErr.textContent = '';
    if (!name || name.length > 64) {
      nameErr.textContent = 'Введите название от 1 до 64 символов';
      return;
    }

    btn.disabled = true;
    var seq = ++mcpIssueSeq;
    apiFetch('/auth/mcp-tokens', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: name }),
    })
      .then(function (res) {
        if (seq !== mcpIssueSeq) return null;
        if (res.status === 401) {
          renderLogin();
          return null;
        }
        // Тело может быть не JSON (404 от nginx до выката google-auth) —
        // тогда причина "HTTP <код>".
        return res.json().catch(function () { return null; }).then(function (data) {
          if (res.status === 409) {
            var e409 = new Error('Слишком много MCP-токенов — отзовите ненужный в списке ниже.');
            e409.full = true;
            throw e409;
          }
          if (res.status !== 201 || !data || !data.token) {
            throw new Error(data && data.error ? data.error : 'HTTP ' + res.status);
          }
          return data;
        });
      })
      .then(function (data) {
        if (!data || seq !== mcpIssueSeq) return;
        showMcpToken(data);
      })
      .catch(function (err) {
        if (seq !== mcpIssueSeq) return;
        var e = document.getElementById('mcp-token-error');
        var b = document.getElementById('mcp-token-issue-btn');
        if (e) e.textContent = err.full ? err.message : 'Не удалось выпустить токен: ' + err.message;
        if (b) b.disabled = false; // название в поле не трогаем
      });
  }

  // data — ответ 201 {token, device_id, name, expires_at}; token отсюда
  // попадает только в value двух textarea.
  function showMcpToken(data) {
    var box = document.getElementById('mcp-token-box');
    if (!box) return;
    mcpBoxMode = 'shown';
    box.innerHTML =
      '<div class="mcp-token-shown">' +
      '<h3>Токен для «' + escapeHtml(data.name || '') + '»</h3>' +
      '<p class="mcp-token-warn">Скопируйте токен сейчас — больше он показан не будет. Отключится ' +
      escapeHtml(formatLocalDateTime(data.expires_at, false)) +
      ', если клиент не будет обращаться к кошельку; каждое обращение продлевает срок, но не дольше 90 дней с выпуска.</p>' +
      '<label class="mcp-field"><span>Токен</span>' +
      '<textarea readonly rows="2" class="mcp-token-value" id="mcp-token-value" spellcheck="false"></textarea></label>' +
      '<div class="mcp-copy-row">' +
      '<button type="button" class="btn btn-secondary" id="mcp-token-copy-btn">Скопировать токен</button>' +
      '<span class="mcp-copy-hint" id="mcp-token-copy-hint"></span></div>' +
      '<label class="mcp-field"><span>Конфиг MCP-клиента (mcp.json LM Studio)</span>' +
      '<textarea readonly rows="10" class="mcp-config-value" id="mcp-config-value" spellcheck="false"></textarea></label>' +
      '<div class="mcp-copy-row">' +
      '<button type="button" class="btn btn-secondary" id="mcp-config-copy-btn">Скопировать конфиг</button>' +
      '<span class="mcp-copy-hint" id="mcp-config-copy-hint"></span></div>' +
      '<div class="mcp-token-buttons">' +
      '<button type="button" class="btn" id="mcp-token-done-btn">Готово</button></div>' +
      '</div>';
    var tokenField = document.getElementById('mcp-token-value');
    var configField = document.getElementById('mcp-config-value');
    tokenField.value = data.token;
    configField.value = mcpConfigText(data.token);
    document.getElementById('mcp-token-copy-btn').addEventListener('click', function () {
      copyFieldText(tokenField, this, document.getElementById('mcp-token-copy-hint'));
    });
    document.getElementById('mcp-config-copy-btn').addEventListener('click', function () {
      copyFieldText(configField, this, document.getElementById('mcp-config-copy-hint'));
    });
    document.getElementById('mcp-token-done-btn').addEventListener('click', function () {
      mcpBoxMode = null;
      renderMcpTokenBox(); // стирает оба textarea вместе с токеном
      loadSettingsDevices(); // новая MCP-сессия появится в списке
    });
  }

  // Копирование секрета с честным фолбэком: в отличие от copyAccessLink,
  // без Clipboard API (стенд по http с IP — не secure context) или при
  // отказе записи НЕ притворяется, что скопировало, а выделяет текст поля и
  // просит нажать Ctrl+C — иначе блок закрыли бы с пустым буфером.
  function copyFieldText(field, btn, hint) {
    var label = btn.getAttribute('data-label') || btn.textContent;
    btn.setAttribute('data-label', label);
    if (hint) hint.textContent = '';
    var selectField = function () {
      field.focus();
      field.select();
      field.setSelectionRange(0, field.value.length); // iOS Safari не выделяет одним select()
      if (hint) hint.textContent = 'Выделено — нажмите Ctrl+C (⌘C на Mac)';
    };
    if (!navigator.clipboard || !navigator.clipboard.writeText) {
      selectField();
      return;
    }
    navigator.clipboard.writeText(field.value).then(function () {
      btn.textContent = 'Скопировано';
      setTimeout(function () { btn.textContent = label; }, 1500);
    }, selectField);
  }

  // "Настройки" — по прямому запросу (2026-09-11), заодно с удалением
  // demo-CRUD "Кошельков": единственная кнопка на сайдбаре "Отчётов" на
  // это место (settings-link-btn) взамен убранной "Кошельки". Две секции:
  // "Устройства" (см. loadSettingsDevices выше — перенесена сюда как есть,
  // без back-кнопки — вся страница теперь один экран) и валюта эквивалента.
  //
  // Валюта эквивалента — то же самое значение, что #eq-currency на
  // "Отчётах" (см. eqCurrencyValue/selectCurrency ниже), но с персистом в
  // localStorage: раньше "Отчёты" при каждом заходе молча откатывались на
  // заглушку из разметки renderReports — теперь стартуют с последнего
  // выбора пользователя, а сам выбор можно поменять и отсюда, не только
  // пикером на "Отчётах" (тот тоже пишет в этот же ключ, см. selectCurrency).
  // С user-eq-currency выбор ещё и на сервере — см. saveEqCurrencyOnServer.
  var EQ_CURRENCY_PREF_KEY = 'eqCurrencyPreference';

  function getEqCurrencyPreference() {
    try {
      return localStorage.getItem(EQ_CURRENCY_PREF_KEY);
    } catch (e) {
      return null; // приватный режим/заблокированное хранилище — просто нет сохранённого предпочтения
    }
  }

  function setEqCurrencyPreference(iso) {
    try {
      localStorage.setItem(EQ_CURRENCY_PREF_KEY, iso);
    } catch (e) {
      // см. getEqCurrencyPreference — предпочтение просто не переживёт эту вкладку
    }
  }

  // Выбор хранится и на сервере (user-eq-currency): PUT /api/settings
  // wallet-api, его читают другие браузеры (preferred_eq_currency в
  // GET /api/reports/currencies, см. applyCurrencyDirectory) и чат (MCP).
  // localStorage остаётся — с ним «Отчёты» рисуются сразу, до ответа
  // справочника. Валюта, которую автовыбор взял сам (сохранённой нет у
  // леджера), в localStorage не пишется — иначе при следующей загрузке
  // перенос отправил бы её на сервер как выбор пользователя; живёт в памяти
  // вкладки, чтобы пикер «Настроек» показывал то же, что «Отчёты».
  var eqCurrencyAuto = null;

  // Заглушка до загрузки справочника: сохранённый код или EUR.
  function eqCurrencyPlaceholder() {
    return eqCurrencyAuto || getEqCurrencyPreference() || 'EUR';
  }

  // Ошибка последнего PUT — подпись под обоими пикерами; выбор не
  // откатывается (он уже в localStorage и на кнопке). Ответы старых PUT,
  // пришедшие после более нового, подпись не трогают (eqCurrencySaveSeq).
  var EQ_CURRENCY_SAVE_ERROR = 'Не удалось сохранить валюту на сервере';
  var eqCurrencySaveFailed = false;
  var eqCurrencySaveSeq = 0;

  function eqCurrencySaveErrorHtml(id) {
    return '<span class="eq-currency-save-err" id="' + id + '"' + (eqCurrencySaveFailed ? '' : ' hidden') + '>' +
      EQ_CURRENCY_SAVE_ERROR + '</span>';
  }

  function renderEqCurrencySaveError() {
    ['currency-save-error', 'settings-currency-save-error'].forEach(function (id) {
      var el = document.getElementById(id);
      if (el) el.hidden = !eqCurrencySaveFailed;
    });
  }

  // Выход: следующий пользователь в той же вкладке (без перезагрузки)
  // снова начинает с выбора на сервере, без чужой подписи об ошибке.
  function resetEqCurrencySession() {
    eqCurrencyInitialDone = false;
    eqCurrencyAuto = null;
    eqCurrencySaveFailed = false;
    eqCurrencySaveSeq++;
  }

  // showError — только для выбора в пикере; перенос (см. applyCurrencyDirectory)
  // падает молча: на старом wallet-api ручки нет, а пользователь ничего не выбирал.
  // В режиме «Посмотреть как клиент» на сервер не пишем: это чужой леджер,
  // а PUT ушёл бы в настройки самого сотрудника поддержки.
  function saveEqCurrencyOnServer(iso, showError) {
    if (viewAsUser) return;
    var seq = ++eqCurrencySaveSeq;
    apiJson('/api/settings', {
      method: 'PUT',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ eq_currency: iso }),
    })
      .then(function (res) {
        if (seq !== eqCurrencySaveSeq || !res) return; // null — 401, renderLogin() уже вызван
        eqCurrencySaveFailed = false;
        renderEqCurrencySaveError();
      })
      .catch(function () {
        if (seq !== eqCurrencySaveSeq || !showError) return;
        eqCurrencySaveFailed = true;
        renderEqCurrencySaveError();
      });
  }

  // Формат отображения дат (по прямому запросу, дефолт дд.мм.гггг) — только
  // ГОТОВЫЙ текст дат, эхом идущих на экран как есть (курсы валют: последняя
  // дата в списке пар, история курса, подписи графика и хинт при наведении).
  // НЕ трогает: <input type="date"> (5 штук в приложении, см. #cur-rate-*/
  // #period-*) — тот их формат отображения задаёт браузер/ОС по value="yyyy-
  // mm-dd" из спеки HTML, JS/CSS отсюда его не переопределяет; и уже готовые
  // "человеческие" форматы других экранов (accessDate, opsDayLabel,
  // bucketAxisLabel и т.п. — "11 сентября 2026"/"Вчера") — те не сырой
  // YYYY-MM-DD текст, а собственный стиль под свой экран, менять их заодно
  // не просили.
  var DATE_FORMAT_PREF_KEY = 'dateFormatPreference';
  var DEFAULT_DATE_FORMAT = 'dmy';

  function getDateFormatPreference() {
    try {
      return localStorage.getItem(DATE_FORMAT_PREF_KEY) || DEFAULT_DATE_FORMAT;
    } catch (e) {
      return DEFAULT_DATE_FORMAT; // см. getEqCurrencyPreference — то же самое приватный режим/блокировка
    }
  }

  function setDateFormatPreference(fmt) {
    try {
      localStorage.setItem(DATE_FORMAT_PREF_KEY, fmt);
    } catch (e) {
      // см. setEqCurrencyPreference — предпочтение просто не переживёт эту вкладку
    }
  }

  // iso — "YYYY-MM-DD" или полный ISO-datetime (тогда время просто отбрасывается).
  function formatDate(iso) {
    if (!iso) return '';
    var d = iso.slice(0, 10);
    var y = d.slice(0, 4), m = d.slice(5, 7), day = d.slice(8, 10);
    switch (getDateFormatPreference()) {
      case 'ymd': return y + '-' + m + '-' + day;
      case 'mdy': return m + '/' + day + '/' + y;
      default: return day + '.' + m + '.' + y; // 'dmy' и любое незнакомое значение
    }
  }

  // Поля <input type="date"> показывают дату в порядке ОС/браузера (12/01/2026),
  // а не в выбранном «Формате даты». Подменяем только отображение: пока поле не в
  // фокусе, родной текст скрыт, а поверх (background-image, SVG с текстом) стоит
  // formatDate(value). В фокусе — родное поле для ввода и календарь. Значение,
  // события и value="yyyy-mm-dd" не меняются. Только Chromium (есть
  // ::-webkit-datetime-edit): в остальных браузерах оставляем как есть, чтобы не
  // было двойного текста.
  var DATE_FMT_PLACEHOLDER = { dmy: 'дд.мм.гггг', ymd: 'гггг-мм-дд', mdy: 'мм/дд/гггг' };
  var DATE_FMT_SUPPORTED = (function () {
    try { return !!(window.CSS && CSS.supports && CSS.supports('selector(::-webkit-datetime-edit)')); } catch (e) { return false; }
  })();

  function refreshDateFmt(el) {
    var cs = window.getComputedStyle(el);
    var v = el.value;
    var text = v ? formatDate(v) : (DATE_FMT_PLACEHOLDER[getDateFormatPreference()] || DATE_FMT_PLACEHOLDER.dmy);
    var color = v ? cs.color : '#a19786';
    var x = (parseFloat(cs.paddingLeft) || 0) + (parseFloat(cs.borderLeftWidth) || 0) + 1;
    var svg = '<svg xmlns="http://www.w3.org/2000/svg" width="400" height="40">' +
      '<text x="' + x + '" y="20" dominant-baseline="central" font-family="' + cs.fontFamily.replace(/"/g, "'") +
      '" font-size="' + cs.fontSize + '" fill="' + color + '">' + escapeHtml(text) + '</text></svg>';
    el.style.backgroundImage = 'url("data:image/svg+xml,' + encodeURIComponent(svg) + '")';
  }

  function enhanceDateInput(el) {
    if (!DATE_FMT_SUPPORTED || el.getAttribute('data-date-fmt')) return;
    el.setAttribute('data-date-fmt', '1');
    el.classList.add('date-fmt');
    var desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    Object.defineProperty(el, 'value', {
      configurable: true,
      get: function () { return desc.get.call(el); },
      set: function (x) { desc.set.call(el, x); refreshDateFmt(el); },
    });
    ['input', 'change', 'blur'].forEach(function (t) { el.addEventListener(t, function () { refreshDateFmt(el); }); });
    refreshDateFmt(el);
  }

  function enhanceDateInputsIn(root) {
    if (!root.querySelectorAll) return;
    if (root.matches && root.matches('input[type="date"]')) enhanceDateInput(root);
    var list = root.querySelectorAll('input[type="date"]');
    for (var i = 0; i < list.length; i++) enhanceDateInput(list[i]);
  }

  function refreshAllDateInputs() {
    var list = document.querySelectorAll('input.date-fmt');
    for (var i = 0; i < list.length; i++) refreshDateFmt(list[i]);
  }

  function startDateInputEnhancer() {
    if (!DATE_FMT_SUPPORTED) return;
    enhanceDateInputsIn(document.body);
    new MutationObserver(function (muts) {
      muts.forEach(function (m) {
        for (var i = 0; i < m.addedNodes.length; i++) {
          if (m.addedNodes[i].nodeType === 1) enhanceDateInputsIn(m.addedNodes[i]);
        }
      });
    }).observe(document.body, { childList: true, subtree: true });
  }
  if (document.body) startDateInputEnhancer();
  else document.addEventListener('DOMContentLoaded', startDateInputEnhancer);

  // Момент (ISO 8601 с поясом, обычно UTC) → дата в МЕСТНОМ поясе браузера в
  // формате из "Формата даты" и, при withTime, " ЧЧ:ММ". formatDate сам
  // отрезает первые 10 символов ISO-строки, т.е. берёт дату по UTC: для
  // 2026-10-31T22:30:00Z в UTC+3 вышло бы 31.10 вместо 01.11. Нужна для
  // моментов (сроки сессий, последнее использование), не для дат операций.
  function formatLocalDateTime(iso, withTime) {
    if (!iso) return '';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return '';
    var p2 = function (n) { return (n < 10 ? '0' : '') + n; };
    var s = formatDate(d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()));
    return withTime ? s + ' ' + p2(d.getHours()) + ':' + p2(d.getMinutes()) : s;
  }

  // Пикер валюты в "Настройках" — по прямому запросу ("сделай такой же
  // красивый, как на Отчётах, с флагом") — тот же виджет currency-picker
  // (currencyRowHtml/categoryIconHtml, style.css), не select с <option>.
  // Отдельные функции от wireCurrencyPicker/selectCurrency на "Отчётах":
  // здесь нет #eq-currency и refreshPeriod() — только чтение/запись
  // eqCurrencyPreference в localStorage, тем же ключом (см. selectCurrency),
  // плюс PUT /api/settings (saveEqCurrencyOnServer).
  function settingsCurrencyValue() {
    return eqCurrencyPlaceholder();
  }

  // Пилюля пересобирается целиком: список валют, выбранная и её флаг.
  function renderSettingsCurrencyPickerList() {
    var current = settingsCurrencyValue();
    pillPickerSetItems('settings-currency', eqCurrencyPillItems(current), current, current);
  }

  function renderSettingsCurrencyPickerButton() {} // кнопка — часть пилюли, см. renderSettingsCurrencyPickerList

  function selectSettingsCurrency(iso) {
    setEqCurrencyPreference(iso); // тот же ключ, что читает пикер на "Отчётах" (selectCurrency)
    eqCurrencyAuto = null;
    saveEqCurrencyOnServer(iso, true);
  }

  function wireSettingsCurrencyPicker() {
    var input = document.getElementById('settings-currency');
    if (input) input.addEventListener('change', function () { selectSettingsCurrency(input.value); });
  }

  // currencyDirectory могло ещё не подгрузиться (Settings открыли раньше,
  // чем ответил GET /api/reports/currencies, который зовёт renderReports() —
  // единственный путь туда) — тогда кнопка/список рендерятся с тем, что
  // есть (пустой список, флаг-заглушка), а этот download перерисует их,
  // когда (если) ответ придёт.
  function downloadSettingsCurrencyDirectory() {
    if (currencyDirectory.length) return; // уже пришёл (обычно — с "Отчётов", см. renderReports)
    fetchReport('currencies', {})
      .then(function (data) {
        if (!data || !data.currencies.length) return;
        applyCurrencyDirectory(data); // сам перерисует пикер; ушли со страницы раньше — elementById вернут null, не страшно
      })
      .catch(function () {}); // тихо — тот же справочник ещё раз запросят "Отчёты"
  }

  function renderSettings() {
    setWide(true);
    var selectedIso = settingsCurrencyValue();
    mcpBoxMode = null; // показанный раньше MCP-токен при новом входе на экран не возвращается
    mcpIssueSeq++;

    app.innerHTML =
      '<h1>Настройки</h1>' +
      '<button type="button" class="btn btn-secondary" id="settings-back-btn">← Назад</button>' +
      '<section class="report-section">' +
      '<h2>Валюта эквивалента</h2>' +
      '<p class="sub">Валюта, в которой по умолчанию открываются «Отчёты» — сохраняется в аккаунте: ' +
      'её видят другие браузеры и чат.</p>' +
      pillPickerHtml('settings-currency', eqCurrencyPillItems(selectedIso), selectedIso, { placeholder: selectedIso }) +
      eqCurrencySaveErrorHtml('settings-currency-save-error') +
      '</section>' +
      '<section class="report-section">' +
      '<h2>Формат даты</h2>' +
      '<p class="sub">Как показывать даты в списках, таблицах и на графике курсов — запоминается в этом ' +
      'браузере. Применяется и к полям выбора даты (когда поле не редактируется).</p>' +
      '<div class="seg" id="settings-date-format" role="radiogroup" aria-label="Формат даты">' +
      [['dmy', '31.12.2026'], ['ymd', '2026-12-31'], ['mdy', '12/31/2026']].map(function (o) {
        return '<button type="button" class="seg-opt" role="radio" data-fmt="' + o[0] + '">' + o[1] + '</button>';
      }).join('') + '</div>' +
      '</section>' +
      '<div id="settings-password-slot"></div>' +
      '<section class="report-section">' +
      '<h2>Устройства</h2>' +
      '<p class="sub">Активные сессии вашего аккаунта — по одной на устройство. ' +
      'Отзыв снимает и refresh-, и парный access-токен немедленно — но только в ' +
      'этом сервисе: доступ к кошелькам/отчётам (wallet-api/wallet-gateway) ' +
      'сохранится до истечения access-токена (обычно 15 минут), см. README google-auth.</p>' +
      '<div id="settings-devices">' +
      '<div id="mcp-token-box"></div>' +
      '<div id="settings-devices-table"><p class="sub">Загрузка…</p></div>' +
      '</div>' +
      '</section>' +
      '<section class="danger-zone">' +
      '<h2>Опасная зона</h2>' +
      '<p class="sub">Удаляет ВСЕ ваши данные без возможности восстановления: кошельки, ' +
      'категории, операции, курсы — и саму учётную запись входа. Если у вас есть общий ' +
      'кошелёк с другими участниками, сначала передайте владение или удалите их на вкладке ' +
      '«Доступ и приглашения» — иначе удаление аккаунта будет отклонено.</p>' +
      '<button type="button" class="btn btn-danger" id="delete-account-btn">Удалить аккаунт</button>' +
      '</section>';

    document.getElementById('settings-back-btn').addEventListener('click', renderReports);
    renderSettingsCurrencyPickerButton();
    renderSettingsCurrencyPickerList();
    wireSettingsCurrencyPicker();

    var dateFormatSeg = document.getElementById('settings-date-format');
    function markDateFormat() {
      var cur = getDateFormatPreference();
      Array.prototype.forEach.call(dateFormatSeg.querySelectorAll('.seg-opt'), function (b) {
        var on = b.getAttribute('data-fmt') === cur;
        b.classList.toggle('active', on);
        b.setAttribute('aria-checked', on ? 'true' : 'false');
      });
    }
    markDateFormat();
    dateFormatSeg.addEventListener('click', function (ev) {
      var b = ev.target.closest ? ev.target.closest('.seg-opt') : null;
      if (!b) return;
      setDateFormatPreference(b.getAttribute('data-fmt'));
      markDateFormat();
      refreshAllDateInputs();
    });

    downloadSettingsCurrencyDirectory();
    renderSettingsPassword();
    renderMcpTokenBox();
    loadSettingsDevices();
    wireDeleteAccount();
  }

  // Секция «Пароль» (change add-password-login): только если сервер включил вход
  // по паролю (GET /auth/methods). Недоступность методов настройки не ломает —
  // секция просто не появляется. Есть ли у пользователя уже пароль, SPA не знает
  // (GET /auth/me этого не отдаёт), поэтому «Текущий пароль» показывается всегда:
  // пользователь Google оставляет его пустым, а сервер сам требует текущий пароль,
  // если он есть (401 «неверный текущий пароль»).
  function renderSettingsPassword() {
    fetchAuthMethods()
      .then(function (info) {
        var slot = document.getElementById('settings-password-slot');
        if (!slot || !authHasMethod(info, 'password')) return;
        slot.innerHTML =
          '<section class="report-section">' +
          '<h2>Пароль</h2>' +
          '<p class="sub">Вход по email и паролю. Если вы входили только через Google, задайте пароль — ' +
          'им можно будет входить без Google. Если пароль уже есть, введите текущий. ' +
          'После сохранения остальные сессии закрываются.</p>' +
          authInsecureWarningHtml() +
          '<form class="auth-form" id="settings-password-form" novalidate>' +
          '<label>Текущий пароль (оставьте пустым, если пароля ещё нет)' +
          '<input type="password" id="pw-current" autocomplete="current-password"></label>' +
          '<label>Новый пароль<input type="password" id="pw-new" autocomplete="new-password"></label>' +
          '<label>Повторите пароль<input type="password" id="pw-new2" autocomplete="new-password"></label>' +
          '<p class="err" id="pw-error" hidden></p>' +
          '<p class="auth-ok" id="pw-ok" hidden></p>' +
          '<button type="submit" class="btn" id="pw-submit">Сохранить пароль</button>' +
          '</form>' +
          '</section>';
        wireSettingsPasswordForm();
      })
      .catch(function () {}); // тихо — остальные секции настроек от этого не зависят
  }

  function wireSettingsPasswordForm() {
    document.getElementById('settings-password-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      setAuthMessage('pw-error', '');
      setAuthMessage('pw-ok', '');
      var current = document.getElementById('pw-current').value;
      var next = document.getElementById('pw-new').value;
      var next2 = document.getElementById('pw-new2').value;
      if (next.length < AUTH_MIN_PASSWORD) {
        setAuthMessage('pw-error', 'Пароль должен быть не короче ' + AUTH_MIN_PASSWORD + ' символов');
        return;
      }
      if (next !== next2) { setAuthMessage('pw-error', 'Пароли не совпадают'); return; }

      var body = { password: next };
      if (current) body.current_password = current;

      // 401 с error=unauthenticated — истёк access-токен: один раз продлеваем
      // сессию и повторяем. Другой 401 — «неверный текущий пароль»: его повторять
      // нельзя, это считалось бы второй неудачной попыткой в лимите сервера.
      function send() { return authPostJson('/auth/password', body); }
      var btn = document.getElementById('pw-submit');
      withBusyButton(btn, function () {
        return send().then(function (r) {
          if (r.res.status === 401 && r.data && r.data.error === 'unauthenticated') {
            return fetch('/auth/refresh', { method: 'POST', credentials: 'include' }).then(function (rr) {
              return rr.ok ? send() : r;
            });
          }
          return r;
        });
      })
        .then(function (r) {
          if (r.res.status === 204) {
            document.getElementById('pw-current').value = '';
            document.getElementById('pw-new').value = '';
            document.getElementById('pw-new2').value = '';
            setAuthMessage('pw-ok', 'Пароль сохранён. Остальные сессии закрыты.');
            return;
          }
          if (r.res.status === 401 && r.data && r.data.error === 'unauthenticated') {
            renderLogin(); // сессия реально кончилась
            return;
          }
          if (r.res.status === 401) { setAuthMessage('pw-error', 'Неверный текущий пароль.'); return; }
          setAuthMessage('pw-error', authErrorText(r));
        })
        .catch(function (err) {
          setAuthMessage('pw-error', 'Не удалось связаться с сервером: ' + err.message);
        });
    });
  }

  // "Удалить аккаунт" (Опасная зона выше) — по прямому запросу: подтверждение,
  // при согласии удаление всей учётки из wallet-api И google-auth. Два
  // РАЗНЫХ сервиса, общей транзакции между ними нет и быть не может —
  // поэтому строго ПОСЛЕДОВАТЕЛЬНО, не Promise.all: сначала данные
  // (DELETE /api/account, wallet-api — через wallet-gateway), ПОТОМ сама
  // идентичность (DELETE /auth/me, google-auth). Если оборвётся ПОСЛЕ
  // первого шага — переживший пользователь БЕЗ данных, безопасно повторить
  // (оба удаления идемпотентны — см. их README/openapi.yaml); в обратном
  // порядке был бы риск идентичности БЕЗ данных, которой они принадлежат,
  // и уже ничей чужой мусор в wallet-api. См. openapi.yaml обоих сервисов,
  // "Удалить аккаунт".
  //
  // Между ними — данные ИИ (DELETE /api/ai/account, wallet-ai): тексты
  // выписок, правила, форматы. Не первыми: wallet-api может отказать (409,
  // кошелёк общий), и аккаунт остался бы без них. wallet-ai необязателен:
  // если он не отвечает, решает пользователь — подождать или удалить без него.
  function deleteAiData() {
    return apiFetch('/api/ai/account', { method: 'DELETE', credentials: 'include' })
      .then(function (res) {
        if (res.status === 401) { renderLogin(); return false; }
        if (res.ok || res.status === 403 || res.status === 404) return true; // ИИ не подключён — стирать нечего
        throw new Error('HTTP ' + res.status);
      })
      .catch(function () {
        return window.confirm(
          'Кошельки и операции удалены, но сервис ИИ сейчас не отвечает: тексты загруженных выписок и правила ' +
          'разбора в нём останутся. Удалить учётную запись всё равно? «Отмена» — повторить удаление позже.');
      });
  }

  function wireDeleteAccount() {
    var btn = document.getElementById('delete-account-btn');
    if (!btn) return;

    btn.addEventListener('click', function () {
      if (!window.confirm(
          'Удалить аккаунт безвозвратно? Будут стёрты ВСЕ ваши кошельки, категории, ' +
          'операции и курсы, а также сама учётная запись входа. Отменить это нельзя.')) {
        return;
      }

      btn.disabled = true;
      apiJson('/api/account', { method: 'DELETE', credentials: 'include' })
        .then(function (data) {
          if (!data) return null; // 401 — apiJson уже показал renderLogin()
          return deleteAiData();
        })
        .then(function (go) {
          if (!go) { btn.disabled = false; return null; }
          // Учётная запись — последней (см. комментарий выше): без неё
          // повторить предыдущие шаги уже нечем.
          return apiJson('/auth/me', { method: 'DELETE', credentials: 'include' }).then(function (authData) {
            if (!authData) return; // 401 — сессия и так уже не пережила бы этот момент
            viewAsUser = null; // тот же приём, что logout-btn — не переживает выход
            currentUser = null;
            resetEqCurrencySession();
            chatForget();
            renderLogin('Аккаунт удалён.');
          });
        })
        .catch(function (err) {
          btn.disabled = false;
          window.alert('Не удалось удалить аккаунт: ' + err.message);
        });
    });
  }

  // Экран "Отчёты" — GET /api/reports/balance|income|expense (wallet-api,
  // org/docs/TODO_mobile_sync.md, Фаза 4). Леджер на MVP один на пользователя
  // (см. план, п. 1.3) — переключателя леджера в UI поэтому нет, только
  // период/дата и валюта эквивалента.

  function firstDayOfMonthIso() {
    var d = new Date();
    d.setDate(1);
    return isoDate(d); // isoDate — function-декларация ниже по файлу, видна отовсюду; см. её комментарий про локальные компоненты вместо toISOString()
  }

  // Период "Обзора" по умолчанию — ПОСЛЕДНИЕ 12 ПОЛНЫХ календарных месяцев,
  // заканчивая предыдущим (по прямому запросу, 2026-09-11: "эти даты по
  // умолчанию год" — раньше, до этого, был всего один предыдущий месяц, см.
  // историю ниже). Не "с начала текущего месяца по сегодня" (было ДО ТОГО —
  // firstDayOfMonthIso() выше и today, см. isoDate(new Date()), тот же приём,
  // что и в opsDayLabel) — тот дефолт в первые дни нового месяца ужимался до
  // нескольких дней (например, 7 сентября — только 1..7 сентября) и почти
  // всегда показывал близкие к нулю суммы. Текущий (предыдущий) месяц НЕ
  // входит — весь год ВСЕГДА завершён, та же причина, что раньше была у
  // одного предыдущего месяца: график, последняя точка которого — "остаток
  // по состоянию на сегодня" вместо "на конец периода", как у остальных
  // точек, был бы кривой линией, а не улучшением. shiftMonth/lastDayOfMonth —
  // те же хелперы, что и у "Динамики" (объявлены ниже по файлу, но это
  // function-декларации, видны отовсюду в модуле).
  function defaultPeriodToIso() {
    return lastDayOfMonth(shiftMonth(firstDayOfMonthIso(), -1));
  }

  function defaultPeriodFromIso() {
    return shiftMonth(firstDayOfMonthIso(), -12);
  }

  // Персист дат фильтра (localStorage, по прямому запросу, 2026-09-11) — тот
  // же приём, что и eqCurrencyPreference у валюты эквивалента (см. ниже):
  // руками выбранный период переживает перезагрузку страницы, вместо того
  // чтобы каждый раз откатываться на дефолт (предыдущий календарный месяц,
  // см. defaultPeriodFromIso/-ToIso выше). Особый случай — дата РАВНА
  // "сегодня" в момент сохранения (по прямому запросу: "если это сегодня —
  // доп. признак, и на следующий день это опять сегодня"): хранится не сама
  // дата, а флаг "это было сегодня", иначе назавтра поле молча показывало бы
  // уже ВЧЕРАШНЕЕ число — при чтении флаг разворачивается в АКТУАЛЬНОЕ
  // "сегодня" на момент открытия страницы, а не в замороженную дату
  // сохранения. isoDate — определена ниже по файлу (function-декларация,
  // видна отовсюду в модуле), тот же UTC-приём "сегодня", что и everywhere
  // (см. firstDayOfMonthIso выше).
  var PERIOD_PREF_KEY = 'reportsPeriodPreference'; // {from, fromToday, to, toToday, groupBy}

  function getPeriodPreference() {
    try {
      var raw = localStorage.getItem(PERIOD_PREF_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (e) {
      return null; // приватный режим/заблокированное хранилище/битый JSON — просто нет сохранённого периода
    }
  }

  // groupByStr — период группировки графиков ("day"/"week"/"month", см.
  // #period-group/groupByValue ниже) — сохраняется в ТОМ ЖЕ объекте, что и
  // даты: это тоже часть фильтра, введённого руками, персистится тем же
  // приёмом (по прямому запросу, 2026-09-11, заодно с самими датами).
  function setPeriodPreference(fromStr, toStr, groupByStr) {
    try {
      var today = isoDate(new Date());
      localStorage.setItem(PERIOD_PREF_KEY, JSON.stringify({
        from: fromStr, fromToday: fromStr === today,
        to: toStr, toToday: toStr === today,
        groupBy: groupByStr,
      }));
    } catch (e) {
      // см. getPeriodPreference — предпочтение просто не переживёт эту вкладку
    }
  }

  // null, если предпочтения ещё нет вовсе — тогда в разметке renderReports в
  // ход идёт дефолт (defaultPeriodFromIso/-ToIso), как и раньше.
  function periodPreferenceFrom() {
    var p = getPeriodPreference();
    if (!p) return null;
    return p.fromToday ? isoDate(new Date()) : p.from;
  }

  function periodPreferenceTo() {
    var p = getPeriodPreference();
    if (!p) return null;
    return p.toToday ? isoDate(new Date()) : p.to;
  }

  function periodPreferenceGroupBy() {
    var p = getPeriodPreference();
    return (p && p.groupBy) || null;
  }

  // Тысячный разделитель для сумм в отчётах (по прямому запросу) — сервер
  // отдаёт "деньги как строку" (см. reports_repo.hpp, "деньги — numeric",
  // не double), поэтому группировка разрядов — чисто текстовая (regex по
  // строке), БЕЗ парсинга в Number: ни малейшего риска потерять точность на
  // большой сумме, само число как пришло, так и остаётся, только с
  // разделителями. Неразрывный пробел ( ), не обычный — группа тысяч
  // не должна сама расползтись переносом строки.
  // Тысячный разделитель для сумм в отчётах (по прямому запросу) — сервер
  // отдаёт "деньги как строку" (см. reports_repo.hpp, "деньги — numeric",
  // не double), поэтому группировка разрядов — чисто текстовая (regex по
  // строке), БЕЗ парсинга в Number: ни малейшего риска потерять точность на
  // большой сумме, само число как пришло, так и остаётся, только с
  // разделителями. Неразрывный пробел (U+00A0), не обычный — группа тысяч
  // не должна сама расползтись переносом строки.
  function groupThousands(numStr) {
    var neg = numStr.charAt(0) === '-' || numStr.charAt(0) === '−';
    var s = neg ? numStr.slice(1) : numStr;
    var dot = s.indexOf('.');
    var intPart = dot < 0 ? s : s.slice(0, dot);
    var fracPart = dot < 0 ? '' : s.slice(dot);
    intPart = intPart.replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
    return (neg ? '−' : '') + intPart + fracPart;
  }

  // Знак валюты эквивалента — сервер /api/reports/* отдаёт только
  // eq_currency_uuid (внутренний id, см. reports_repo.hpp), не символ.
  // Раньше здесь была небольшая ЗАШИТАЯ таблица из десятка популярных ISO-
  // кодов (свободный текстовый ввод не позволял узнать символ иначе); теперь
  // #eq-currency — <select>, построенный из GET /api/reports/currencies (см.
  // loadCurrencies), и currencySymbolByIso — РЕАЛЬНЫЙ символ ИМЕННО ТЕХ
  // валют, что видны этому леджеру (включая локальные/крипто, которых в
  // зашитой таблице не могло быть по определению). Код, которого в
  // справочнике нет (список ещё не пришёл, либо сам код почему-то не
  // числится в нём), показывается как есть — ISO-код и сам по себе
  // достаточно однозначный "знак".
  var currencySymbolByIso = {}; // iso_code -> symbol, из loadCurrencies()

  function eqCurrencySymbol() {
    var iso = eqCurrencyValue();
    return currencySymbolByIso[iso] || iso;
  }

  // Сумма в валюте эквивалента, отформатированная для показа: разделитель
  // разрядов + знак валюты разом — единая точка для KPI/"Структуры"/
  // "Динамики"/итогов "Списка операций". Не показывает "~" сама (это разные
  // условия у разных вызывающих — total-level incomplete-флаг в одних
  // местах, пустая строка на КОНКРЕТНОЙ строке в других), просто форматирует
  // число, которое ей передали. escapeHtml на знаке — не паранойя: если
  // ISO-кода нет в currencySymbolByIso, eqCurrencySymbol() возвращает сам
  // текущий #eq-currency.value дословно (см. её комментарий выше).
  function fmtEq(numStr) {
    return groupThousands(numStr) + ' ' + escapeHtml(eqCurrencySymbol());
  }

  // Сумма в СВОЕЙ валюте операции (не в эквиваленте, см. fmtEq выше) — знак
  // приходит от сервера (OperationRow.symbol, "Список операций"), не из
  // ввода пользователя, но экранируем и его — то же правило "не доверяй
  // тексту в innerHTML", что и везде в этом файле.
  function fmtNative(numStr, symbol) {
    return groupThousands(numStr) + ' ' + escapeHtml(symbol);
  }

  function formatEqAmount(currencyUuid, eqCurrencyUuid, eqValue) {
    if (eqValue === '') return '<span class="eq-missing">~</span>';
    var formatted = fmtEq(eqValue);
    return currencyUuid === eqCurrencyUuid ? formatted : '≈ ' + formatted;
  }

  function reportsErrorHtml(message) {
    return '<p class="err">' + escapeHtml(message) + '</p>';
  }

  // Кэш ответов /api/reports/* — ключ - путь+query целиком (см. cacheKey
  // ниже), поэтому две ЛОГИЧЕСКИ одинаковые выборки (тот же период, та же
  // валюта, тот же режим сравнения — то есть в точности состояние, которое
  // captureReportsState() запомнил в reportsHistory ДО перехода "с
  // деталями") неотличимы и переиспользуют один и тот же ответ. Именно
  // поэтому "Назад" (goReportsBack) не требует отдельного кода для
  // "восстановить без похода в сеть" — он просто ставит старые значения
  // фильтра назад в поля и зовёт тот же refreshPeriod(), что и всегда: если
  // под эти значения уже что-то грузили (а при переходе "с деталями" —
  // всегда грузили, см. renderReports(), там всё разом), fetchReport()
  // отдаёт кэш, не сеть. Сбрасывается намеренно в двух местах: кнопка
  // "Обновить" (по прямому запросу — "перезапрос только по кнопке обновить,
  // и если нужные данные не были запрошены") и сам новый заход на "Отчёты"
  // (renderReports() — та же логика, что и у reportsHistory, см. там же).
  var reportsCache = {};

  // Запросы В ПОЛЁТЕ — по прямому запросу ("правь все пункты по нагрузке":
  // Обзор/Динамика/Категории во времени открываются ОДНИМ заходом на
  // "Отчёты" и КАЖДЫЙ сам заново запускает свою цепочку fetchReport, ещё до
  // того, как первый ответ вообще пришёл — reportsCache (кэш по РЕЗУЛЬТАТУ)
  // тут бессилен: на момент второго/третьего вызова кэш ещё пуст, запись в
  // него происходит только ПОСЛЕ ответа сети, а он к тому моменту уже давно
  // ушёл отдельным запросом. reportsInFlight ловит именно этот момент —
  // если запрос с ТЕМ ЖЕ path+query уже в полёте, второй (и третий) вызов
  // получает ТУ ЖЕ promise, а не плодит свой сетевой запрос. Особенно
  // ощутимо для /operations (см. fetchAllOperations) — если бы Обзор
  // запрашивал ТО ЖЕ окно, что и Динамика/Категории (см. refreshPeriod), вся
  // курсорная пагинация страница за страницей делилась бы между всеми
  // тремя, а не троилась.
  var reportsInFlight = {};

  // Предел одновременных запросов /api/reports/* — из /config.json (nginx, значение берётся из
  // WEB_REPORTS_MAX_CONCURRENCY, entrypoint/42-web-config.sh). 0 или файла нет — без предела,
  // как раньше. На медленном хосте (Raspberry Pi 1, одно ядро) пачка из 8–10 параллельных
  // отчётов не укладывается в таймаут гейтвея и мешает друг другу: с пределом 1 они идут
  // по очереди (FIFO) (wallet-api#71). Предел действует на сетевые запросы; кэш и reportsInFlight
  // выше по стеку, их он не трогает.
  var webConfigPromise = null;
  function loadWebConfig() {
    if (!webConfigPromise) {
      webConfigPromise = fetch('/config.json', { cache: 'no-store' })
        .then(function (res) { return res.ok ? res.json() : {}; })
        .catch(function () { return {}; });
    }
    return webConfigPromise;
  }
  var reportsLimiter = { running: 0, queue: [] };
  function pumpReportsQueue(max) {
    while (reportsLimiter.running < max && reportsLimiter.queue.length > 0) {
      reportsLimiter.running++;
      reportsLimiter.queue.shift()();
    }
  }
  function limitedReportFetch(url, options) {
    return loadWebConfig().then(function (cfg) {
      var max = parseInt(cfg && cfg.reports_max_concurrency, 10) || 0;
      if (max <= 0) return apiFetch(url, options);
      return new Promise(function (resolve, reject) {
        reportsLimiter.queue.push(function () {
          apiFetch(url, options).then(resolve, reject).finally(function () {
            reportsLimiter.running--;
            pumpReportsQueue(max);
          });
        });
        pumpReportsQueue(max);
      });
    });
  }

  function fetchReport(path, params) {
    // "Посмотреть как клиент" — единственная точка, где as_user_id
    // подмешивается в запрос (см. viewAsUser выше): копия params, не мутация
    // объекта вызывающего кода (он мог бы использовать его дальше, например
    // для собственного ключа кэша на своей стороне) — обычный цикл, не
    // Object.assign, тем же ES5-стилем, что и весь остальной файл.
    if (viewAsUser) {
      var paramsWithAsUser = {};
      for (var pk in params) if (params.hasOwnProperty(pk)) paramsWithAsUser[pk] = params[pk];
      paramsWithAsUser.as_user_id = viewAsUser.id;
      params = paramsWithAsUser;
    }
    var query = Object.keys(params)
      .map(function (k) { return encodeURIComponent(k) + '=' + encodeURIComponent(params[k]); })
      .join('&');
    var cacheKey = path + '?' + query;
    if (reportsCache.hasOwnProperty(cacheKey)) return Promise.resolve(reportsCache[cacheKey]);
    if (reportsInFlight.hasOwnProperty(cacheKey)) return reportsInFlight[cacheKey];

    var promise = limitedReportFetch('/api/reports/' + path + '?' + query, { credentials: 'include' })
      .then(function (res) {
        if (res.status === 401) {
          renderLogin(); // refresh тоже не спас — сессия реально кончилась
          return null; // 401 — не кэшируем: это не данные, а сигнал "перелогинься"
        }
        // Тело ошибки может быть не JSON (404 гейтвея на неизвестный путь) —
        // тогда просто «HTTP <код>». status — в самой ошибке: «Капитал»
        // отличает 404 (wallet-report без ручки, capital-assets D7) от сбоя.
        var body = res.ok ? res.json() : res.json().catch(function () { return null; });
        return body.then(function (data) {
          if (!res.ok) {
            var err = new Error(data && data.error ? data.error : 'HTTP ' + res.status);
            err.status = res.status;
            throw err;
          }
          reportsCache[cacheKey] = data; // кэшируем ТОЛЬКО успешный ответ — ошибка не должна "залипать"
          return data;
        });
      })
      .finally(function () {
        // Снимается независимо от исхода — упавший запрос НЕ должен
        // навсегда "застрять" в reportsInFlight (следующий вызов с тем же
        // ключом обязан получить шанс попробовать заново, а не унаследовать
        // чужой отказ до конца жизни SPA).
        delete reportsInFlight[cacheKey];
      });
    reportsInFlight[cacheKey] = promise;
    return promise;
  }

  // /api/reports/operations теперь отдаёт курсорными страницами по 1000 (по
  // прямому запросу, 2026-09-12 — "если выбираем 20 лет, то нет
  // необходимости доставать всё"). "Обзору"/"Динамике"/"Категориям во
  // времени" для клиентской агрегации (sumIncomeExpenseByBucket,
  // buildCatsFromOperations) по-прежнему нужны ВСЕ операции окна целиком —
  // им курсор не нужен, они просто дособирают его сами, страница за
  // страницей, вместо одного гигантского запроса, каким был раньше один
  // fetchReport('operations', ...). Итоговая форма ({operations, incomplete})
  // — та же, что и раньше отдавал fetchReport('operations', ...) целиком
  // (has_more/next_cursor_* — только служебные поля отдельных страниц,
  // наружу отсюда не нужны), поэтому вызывающий код (refreshOverview/
  // refreshDynamics/refreshCategories) не меняется вовсе.
  //
  // "Список операций" (человек скроллит) эту функцию НЕ использует — там
  // настоящая ленивая подгрузка по доскроллу, см. wireOpsInfiniteScroll:
  // предзагружать всё окно целиком там как раз и значило бы наступить на
  // грабли, ради которых пагинация вообще заводилась.
  function fetchAllOperations(params) {
    var operations = [];
    var incomplete = false;

    function loadPage(cursorDate, cursorUuid) {
      var pageParams = { from: params.from, to: params.to, eq_currency: params.eq_currency, limit: 1000 };
      if (cursorDate) {
        pageParams.cursor_date = cursorDate;
        pageParams.cursor_uuid = cursorUuid;
      }
      return fetchReport('operations', pageParams).then(function (data) {
        if (!data) return null; // 401 — renderLogin() уже сработал внутри fetchReport
        operations = operations.concat(data.operations);
        if (data.incomplete) incomplete = true;
        if (data.has_more) return loadPage(data.next_cursor_date, data.next_cursor_uuid);
        return { operations: operations, incomplete: incomplete };
      });
    }

    return loadPage(null, null);
  }

  // Батчинг /api/reports/balance-at-dates (по прямому запросу, 2026-09-11) —
  // попытка чинить "Failed to fetch" на "Обзоре"/"Динамике" на клиенте, ДО
  // того как появилось /api/reports/balance-series (сервер сам строит
  // границы бакетов из from/to/step, см. reports.cpp::handle_balance_series)
  // — теперь оба экрана зовут balance-series напрямую, отдельного батчинга
  // не нужно. Сам /balance-at-dates остался — им по-прежнему пользуются
  // "Кошельки и остатки" (см. refreshWalletBalances), там всегда ≤14 дат,
  // ограничение URI недостижимо.

  // "Итого" помечается "~" (а не оставляется без числа, как у отдельной
  // строки) — сумма реальна, но занижена на неизвестную величину: то же
  // правило "в агрегатах ~ перекрывает ≈", что и в Android-приложении (см.
  // android-wallet/docs/ARCHITECTURE.md).
  function reportTotalHtml(data) {
    return (data.incomplete ? '~ ' : '') + fmtEq(data.total_eq);
  }

  function eqCurrencyValue() {
    return document.getElementById('eq-currency').value.trim().toUpperCase() || eqCurrencyPlaceholder();
  }

  // Справочник валют — сами строки {uuid, iso_code, name, symbol,
  // icon_sha256} из GET /api/reports/currencies (loadCurrencies), нужен и
  // для построения списка (renderCurrencyPickerList), и для отображения
  // выбранной валюты в кнопке (renderCurrencyPickerButton) — оба места берут
  // отсюда, не ходят в сеть заново.
  var currencyDirectory = [];

  // Валюты для пикеров эквивалента ("Отчёты", "Настройки") и автовыбора в
  // loadCurrencies (currency-ui-tweaks, design D1) — правило в одном месте:
  // только show_in_equivalent (нет поля — старый wallet-report — значит
  // true, D6) плюс текущая, даже если её скрыли (отчёты не перескакивают
  // молча в другую валюту); флаг снят у всех — весь справочник. Пикеры
  // формы "Добавить пару" флаг не учитывают (там справочник целиком).
  function eqPickerCurrencies(currentIso) {
    var anyShown = false;
    var list = currencyDirectory.filter(function (c) {
      var shown = c.show_in_equivalent !== false;
      if (shown) anyShown = true;
      return shown || c.iso_code === currentIso;
    });
    return anyShown ? list : currencyDirectory.slice();
  }

  // Пилюля валюты эквивалента пересобирается целиком (список, выбранная, флаг);
  // вызывается и после загрузки справочника, и после goReportsBack() (кнопка
  // «Назад» меняет #eq-currency.value напрямую — пилюлю надо перерисовать).
  function renderCurrencyPickerList() {
    var current = eqCurrencyValue();
    pillPickerSetItems('eq-currency', eqCurrencyPillItems(current), current, current);
  }

  function renderCurrencyPickerButton() {} // кнопка — часть пилюли, см. renderCurrencyPickerList

  // Выбор валюты в пикере — по прямому запросу ("смена валюты эквивалента
  // так же обновляет данные") сразу зовёт refreshPeriod(), а не ждёт клика
  // по "Обновить" (та же логика, что и у смены "Сравнить с" в шапке).
  // Отдельно "инвалидировать кэши других страниц" не нужно: eq_currency —
  // часть query-строки КАЖДОГО запроса к /api/reports/* (см. cacheKey в
  // fetchReport), значит смена валюты сама по себе уже даёт другой ключ
  // кэша везде, где эта валюта участвует — включая вкладки, до которых
  // refreshPeriod() дойдёт не сразу (Структура/Динамика/Список
  // операций/Категории — она и их всех перезапрашивает, см. её код).
  // selectCurrency — выбор пользователя (localStorage + PUT /api/settings);
  // setReportsEqCurrency — только смена на экране, для автовыбора в
  // applyCurrencyDirectory.
  function selectCurrency(iso) {
    setEqCurrencyPreference(iso); // тот же ключ, что читает "Настройки" — пикер здесь тоже меняет предпочтение
    eqCurrencyAuto = null;
    saveEqCurrencyOnServer(iso, true);
    setReportsEqCurrency(iso);
  }

  function setReportsEqCurrency(iso) {
    document.getElementById('eq-currency').value = iso;
    renderCurrencyPickerList();
    refreshPeriod();
  }

  // Узел пилюли пересоздаётся при каждом renderReports(), слушатель вешается заново.
  function wireCurrencyPicker() {
    var input = document.getElementById('eq-currency');
    if (input) input.addEventListener('change', function () { selectCurrency(input.value); });
  }

  // Справочник валют эквивалента (GET /api/reports/currencies, по прямому
  // запросу — "валюта эквивалента справочником") — грузится при открытии
  // "Отчётов" (см. конец renderReports()) и по "Обновить" (wallet-web#12),
  // но не при каждом refreshPeriod(): список валют леджера не зависит от
  // периода/фильтров.
  // Пока ответ не пришёл, #eq-currency держит заглушку из разметки —
  // сохранённый в localStorage код или EUR (eqCurrencyPlaceholder, см.
  // renderReports) — с ним отчёты открываются сразу, кнопка пикера при этом
  // показывает пустой флаг-заглушку (currencyDirectory ещё пуст).
  function loadCurrencies() {
    return fetchReport('currencies', {}) // promise — для reloadCurrencyDirectory ниже; renderReports его не ждёт
      .then(function (data) {
        // Пустой справочник (леджера нет вовсе и ни одной ОБЩЕЙ валюты в
        // схеме — см. README wallet-api) — не заменять список валют
        // буквально пустым, заглушка в кнопке так и останется висеть.
        if (!data || !data.currencies.length) return;
        applyCurrencyDirectory(data);
      })
      .catch(function () { /* справочник недоступен — молча остаёмся со значением по умолчанию */ });
  }

  // Начальная валюта выбирается один раз за загрузку страницы, по первому
  // успешному ответу справочника (user-eq-currency): preferred_eq_currency
  // (выбор на сервере, с любого устройства) → localStorage, если код есть в
  // справочнике → EUR, если есть и не скрыт → первая нескрытая. Дальше
  // (повторный заход в «Отчёты», «Обновить») сервер не перекрывает текущую
  // валюту: иначе после неудачного PUT «Обновить» молча откатил бы выбор
  // пользователя. На «Отчётах» — только если #eq-currency всё ещё держит
  // заглушку разметки: F5 с другим eq в hash (applyReportsHistoryState)
  // восстанавливает именно его.
  var eqCurrencyInitialDone = false;
  var eqCurrencyPlaceholderIso = ''; // что renderReports положил в #eq-currency

  // EUR — если есть у леджера и не скрыт из эквивалента; иначе первая
  // валюта списка пикера (справочник ORDER BY iso_code на сервере, см.
  // reports_repo.hpp; без скрытых — eqPickerCurrencies).
  function autoEqCurrency() {
    var list = eqPickerCurrencies(null);
    var eur = list.filter(function (c) { return c.iso_code === 'EUR' && c.show_in_equivalent !== false; })[0];
    return eur ? 'EUR' : list[0].iso_code;
  }

  function applyCurrencyDirectory(data) {
    currencyDirectory = data.currencies;
    currencySymbolByIso = {};
    data.currencies.forEach(function (c) { currencySymbolByIso[c.iso_code] = c.symbol; });

    var isoList = data.currencies.map(function (c) { return c.iso_code; });
    var onReports = !!document.getElementById('eq-currency');
    var current = onReports ? eqCurrencyValue() : settingsCurrencyValue();
    var pick = null;

    if (!eqCurrencyInitialDone) {
      eqCurrencyInitialDone = true;
      if (!onReports || current === eqCurrencyPlaceholderIso) {
        // В режиме «Посмотреть как клиент» справочник чужой — серверный
        // выбор и перенос не применяются (см. saveEqCurrencyOnServer).
        var preferred = viewAsUser || typeof data.preferred_eq_currency !== 'string' ? null
          : data.preferred_eq_currency.toUpperCase();
        var stored = getEqCurrencyPreference();
        if (preferred && isoList.indexOf(preferred) >= 0) {
          pick = preferred;
          setEqCurrencyPreference(pick); // выбор с другого устройства — и в этот браузер
          eqCurrencyAuto = null;
        } else if (stored && isoList.indexOf(stored) >= 0) {
          pick = stored;
          eqCurrencyAuto = null;
          // Перенос: на сервере пусто, а в этом браузере выбор есть — один
          // раз отправить. Автовыбор (EUR/первая) не переносится.
          if (!viewAsUser && data.preferred_eq_currency == null) saveEqCurrencyOnServer(pick, false);
        }
      }
    }
    if (!pick && isoList.indexOf(current) >= 0) pick = current;
    // Текущая валюта (заглушка или сохранённая) могла не совпасть ни с
    // одной реальной валютой этого леджера — тогда молча остались бы висеть
    // под несуществующей валютой, и KPI на "Обзоре" падали бы 400
    // "неизвестный ISO-код". Берём автовыбор и перезапрашиваем период.
    if (!pick) {
      pick = autoEqCurrency();
      eqCurrencyAuto = pick;
    }

    if (onReports) {
      if (pick !== current) setReportsEqCurrency(pick); // сам перерисует кнопку/список и позовёт refreshPeriod()
      renderCurrencyPickerList();
      renderCurrencyPickerButton();
    }
    renderSettingsCurrencyPickerList(); // перезапрос после записи валюты (D3) — оба пикера; вне своего экрана — no-op
    renderSettingsCurrencyPickerButton();
    renderCurCurrencies(); // вкладка "Справочник валют" могла открыться раньше, чем пришёл справочник
  }

  // Перезапрос справочника после записи валюты (POST/PATCH/DELETE
  // /api/currencies*, design D3): сбросить его ключ в reportsCache (с
  // as_user_id или без — все варианты) и загрузить заново тем же
  // loadCurrencies(). Ответ записи несёт готовую строку, но перезапрос
  // заодно подтягивает правки с телефона и не дублирует на клиенте правило
  // wallet-report "своя валюта перекрывает общую".
  function reloadCurrencyDirectory() {
    Object.keys(reportsCache).forEach(function (k) {
      if (k.indexOf('currencies?') === 0) delete reportsCache[k];
    });
    return loadCurrencies();
  }

  function addDays(date, days) {
    var d = new Date(date.getTime());
    d.setDate(d.getDate() + days);
    return d;
  }

  // "Обзор" (Design/.../Отчёты - веб.dc.html, экран "обзор", по прямому
  // запросу — БЕЗ групп категорий и БЕЗ "обязательных платежей", пользователь
  // явно исключил оба). Заменил прежние отдельные таблицы "Баланс на начало
  // дня"/"Доход"/"Расход" целиком — тем же приёмом простоты, что и остальной
  // этот экран (без графических библиотек, полосы/столбцы — обычные div'ы).

  var MONTH_ABBR = ['янв', 'фев', 'мар', 'апр', 'май', 'июн', 'июл', 'авг', 'сен', 'окт', 'ноя', 'дек'];
  var WEEKDAY_ABBR = ['Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб', 'Вс'];

  function kpiChipHtml(nowStr, beforeStr, goodDirection) {
    // goodDirection: 'up' — рост хороший (доход/итог), 'down' — рост плохой
    // (расход). before === null — сравнение выключено (cmp-mode "none"),
    // чипа не показываем вовсе, а не "0%" — это не то же самое, что "не изменилось".
    if (beforeStr === null || beforeStr === undefined) return '';
    var before = parseFloat(beforeStr);
    var now = parseFloat(nowStr);
    if (!(before > 0)) return ''; // от нуля/отрицательного % не посчитать осмысленно
    var pct = ((now - before) / before) * 100;
    var isGood = goodDirection === 'up' ? pct >= 0 : pct <= 0;
    var sign = pct > 0 ? '+' : '';
    return (
      '<span class="kpi-chip ' + (isGood ? 'chip-good' : 'chip-bad') + '">' +
      sign + Math.round(pct) + '%</span>'
    );
  }

  function kpiTileHtml(label, value, chipHtml, sub) {
    return (
      '<div class="kpi-tile">' +
      '<div class="kpi-label">' + escapeHtml(label) + '</div>' +
      '<div class="kpi-value">' + value + '</div>' +
      '<div class="kpi-foot">' + chipHtml + '<span class="kpi-sub">' + escapeHtml(sub) + '</span></div>' +
      '</div>'
    );
  }

  function renderOverviewKpis(income, expense, balance, cmpIncome, cmpExpense) {
    var el = document.getElementById('overview-kpis');
    var itogNow = parseFloat(income.total_eq) - parseFloat(expense.total_eq);
    var itogNowStr = (itogNow < 0 ? '−' : '') + fmtEq(Math.abs(itogNow).toFixed(2));
    var itogChip = '';
    if (cmpIncome && cmpExpense) {
      var itogBefore = parseFloat(cmpIncome.total_eq) - parseFloat(cmpExpense.total_eq);
      itogChip = kpiChipHtml(String(itogNow), String(itogBefore), 'up');
    }
    el.innerHTML =
      kpiTileHtml('Расход', (expense.incomplete ? '~ ' : '') + fmtEq(expense.total_eq),
        kpiChipHtml(expense.total_eq, cmpExpense ? cmpExpense.total_eq : null, 'down'), 'за период') +
      kpiTileHtml('Доход', (income.incomplete ? '~ ' : '') + fmtEq(income.total_eq),
        kpiChipHtml(income.total_eq, cmpIncome ? cmpIncome.total_eq : null, 'up'), 'за период') +
      kpiTileHtml('Итог', itogNowStr, itogChip, 'доход минус расход') +
      kpiTileHtml('Остаток', (balance.incomplete ? '~ ' : '') + fmtEq(balance.total_eq), '',
        // total_eq с capital-assets — только ликвидные; ненулевой capital_eq
        // говорит, что часть денег — в активах (нет поля — старый сервер).
        parseFloat(balance.capital_eq) ? 'на конец периода, без капитала' : 'на конец периода');
  }

  // Столбцы кликабельны (по прямому запросу — "если мы выбрали какой-то
  // месяц, то мы даём детали по нему из соответствующего отчёта", для этой
  // панели это "Динамика") — клик зовёт goToMonthDetail (см. ниже, у
  // "Динамики": пушит текущее состояние "Отчётов" в историю, переключает
  // вкладку и сразу выбирает ТОТ ЖЕ бакет там). Окно этой панели теперь —
  // ВЕСЬ выбранный period-from/-to (по прямому запросу, 2026-09-11: "в
  // обзоре почему-то всегда 12 месяцев" — было ФИКСИРОВАННОЕ окно в 12
  // месяцев, назависимое от периода фильтра; см. историю refreshPeriod) —
  // строгое подмножество окна "Динамики" (у неё то же curFrom/curTo плюс
  // период сравнения ДО него, см. refreshDynamics), поэтому бакет,
  // кликабельный здесь, гарантированно уже есть в dynMonths.
  // balances — по прямому запросу ("добавь линией текущее состояние в
  // эквиваленте, сколько осталось после этого бакета"): по одному элементу
  // BalanceReport на каждый month в ТОМ ЖЕ порядке (см. refreshPeriod, откуда
  // приходит) — остаток на конец бакета, тот же смысл, что у KPI "Остаток"
  // (f_balance_to_date), просто на каждый бакет окна, а не только на
  // period-to. Необязателен (см. вызов ниже с пустым массивом, пока остатки
  // ещё грузятся) — тогда просто нет линии, бары рисуются как раньше.
  function renderOverviewMonthlyChart(data, balances) {
    var el = document.getElementById('overview-monthly-chart');
    var months = data.months;
    var groupBy = groupByValue();
    // Заголовок панели — по прямому запросу больше НЕ "· 12 месяцев" (тот
    // хвост был враньём мимо самого выбранного периода, см. историю выше) —
    // просто "Расход и доход по месяцам/неделям/дням", в зависимости от
    // группировки.
    var titleEl = document.getElementById('overview-monthly-title');
    if (titleEl) titleEl.textContent = 'Расход и доход по ' + GROUP_UNIT[groupBy].dat_pl;
    if (!months.length) {
      el.innerHTML = '<p class="wallet-empty">Нет данных.</p>';
      return;
    }
    var maxVal = 1;
    months.forEach(function (m) {
      maxVal = Math.max(maxVal, parseFloat(m.expense_eq) || 0, parseFloat(m.income_eq) || 0);
    });
    // Ни у баров, ни у точек остатка больше НЕТ своего title (по прямому
    // запросу — "более удобное решение вместо хинта": вертикальная линия +
    // один общий хинт под курсором вместо отдельной нативной подсказки на
    // каждый элемент, см. wireMonthlyChartCrosshair ниже) — курсор всё ещё
    // pointer/hover (.ov-bar-col в style.css), клик по-прежнему открывает
    // "Динамику" за этот бакет.
    var bars = months
      .map(function (m) {
        var expH = Math.round(((parseFloat(m.expense_eq) || 0) / maxVal) * 100);
        var incH = Math.round(((parseFloat(m.income_eq) || 0) / maxVal) * 100);
        return (
          '<div class="month-bar-col ov-bar-col" data-month="' + m.month_start + '">' +
          '<div class="month-bars">' +
          '<div class="month-bar expense" style="height:' + expH + '%"></div>' +
          '<div class="month-bar income" style="height:' + incH + '%"></div>' +
          '</div>' +
          '<div class="month-label">' + bucketAxisLabel(m.month_start, groupBy) + '</div>' +
          '</div>'
        );
      })
      .join('');
    var hasBalanceLine = balances && balances.length === months.length;
    // Линия капитала — только вместе с линией остатка: остатки не подошли
    // (401, число бакетов не совпало) — нет обеих.
    var hasCapital = hasBalanceLine && hasCapitalLine(balances);
    // Медиана — по прямому запросу ("линией на график, медиану на траты и
    // доход"): в отличие от остатка (см. комментарий про его НЕЗАВИСИМУЮ
    // шкалу чуть ниже) медиана расхода/дохода — величина ТОГО ЖЕ порядка,
    // что и сами бары, и ложится на их общую шкалу (maxVal) без отдельной
    // нормализации. На одной точке медиана вырожденная (совпадает с этим
    // единственным баром) — линия смысла не несёт, поэтому прячем её и из
    // графика, и из легенды.
    var hasMedianLines = months.length >= 2;
    var expenseVals = months.map(function (m) { return parseFloat(m.expense_eq) || 0; });
    var incomeVals = months.map(function (m) { return parseFloat(m.income_eq) || 0; });
    var medians = hasMedianLines ? { expense: median(expenseVals), income: median(incomeVals) } : null;
    // σ — по прямому запросу ("среднеквадратичное отклонение по обоим
    // показателям в обзор"), после обсуждения — полупрозрачная полоса ±σ
    // ВОКРУГ СРЕДНЕГО (см. renderStdDevBands), не вокруг медианы: это два
    // разных центра, mean тут посчитан только ради этой полосы, отдельно на
    // графике не показан.
    var means = hasMedianLines ? { expense: mean(expenseVals), income: mean(incomeVals) } : null;
    var stdevs = hasMedianLines
      ? { expense: stddev(expenseVals, means.expense), income: stddev(incomeVals, means.income) }
      : null;
    var notes = [];
    if (data.incomplete) notes.push('~ у части периода не нашёлся курс, суммы занижены');
    if (hasMedianLines) notes.push('Полупрозрачная область — разброс ±σ вокруг среднего.');
    el.innerHTML =
      '<div class="chart-legend"><span><span class="legend-dot expense"></span>расход</span>' +
      '<span><span class="legend-dot income"></span>доход</span>' +
      (hasBalanceLine ? '<span><span class="legend-dot balance"></span>остаток на конец периода</span>' : '') +
      (hasCapital ? CAPITAL_LEGEND_HTML : '') +
      (hasMedianLines
        ? '<span><span class="legend-line expense"></span>медиана расхода</span>' +
          '<span><span class="legend-line income"></span>медиана дохода</span>'
        : '') +
      '</div>' +
      '<div class="month-chart">' + bars + '</div>' +
      (notes.length ? '<div class="treemap-note">' + notes.join(' ') + '</div>' : '');

    Array.prototype.forEach.call(el.querySelectorAll('.ov-bar-col'), function (colEl) {
      colEl.addEventListener('click', function () {
        goToMonthDetail(colEl.getAttribute('data-month'));
      });
    });

    // Своя (не общая с барами) шкала — остаток копится годами и почти
    // всегда на порядки больше/меньше месячного расхода/дохода: на шкале
    // баров линия легла бы плоской либо вовсе за краем графика (та же
    // причина, по которой линию "среднее за 3" из дизайна в своё время НЕ
    // перенесли на "Динамику" — см. её раздел ниже, куда позже добавили ТУ
    // ЖЕ линию остатка, но уже со своей независимой шкалой, а не общей с
    // барами) — здесь читается только ФОРМА (растёт/падает остаток), точное
    // число — в общем хинте под курсором.
    var chartEl = el.querySelector('.month-chart');
    thinAxisLabels(chartEl); // ДО оверлеев — плотный режим меняет раскладку столбцов, см. её комментарий
    if (hasBalanceLine) renderMonthlyBalanceLine(chartEl, '.ov-bar-col', months, balances);
    if (hasCapital) renderMonthlyBalanceLine(chartEl, '.ov-bar-col', months, balances, 'capital_eq', 'capital');
    if (hasMedianLines) {
      // Полоса ±σ — ДО пунктира медианы (см. комментарий у renderStdDevBands
      // про порядок position:absolute оверлеев): иначе пунктир потерялся бы
      // под полупрозрачной заливкой.
      renderStdDevBands(
        chartEl, '.ov-bar-col',
        [
          { lo: means.expense - stdevs.expense, hi: means.expense + stdevs.expense, cls: 'expense' },
          { lo: means.income - stdevs.income, hi: means.income + stdevs.income, cls: 'income' },
        ],
        maxVal);
      renderMedianLines(
        chartEl, '.ov-bar-col',
        [{ value: medians.expense, cls: 'expense' }, { value: medians.income, cls: 'income' }],
        maxVal);
    }
    wireMonthlyChartCrosshair(chartEl, '.ov-bar-col', months, hasBalanceLine ? balances : null, groupBy, medians, stdevs);
  }

  // Прореживание подписей оси X (по прямому запросу, 2026-09-22: "два года
  // по дням/неделям — подписи налезают друг на друга") — подпись по-прежнему
  // рендерится у КАЖДОГО столбца (точная дата бакета всё равно в хинте под
  // курсором), но видимой остаётся только каждая step-я: step — сколько
  // столбцов занимает самая широкая подпись плюс зазор. Скрытые —
  // visibility:hidden, не display:none: высота строки подписей не должна
  // меняться, от неё считают геометрию оверлеи (barsAreaGeometry,
  // renderMonthlyBalanceLine). Считается по РЕАЛЬНОЙ ширине графика, поэтому
  // через ResizeObserver: "Динамика"/"Категории" рисуются, пока их вкладка
  // скрыта (ширина 0) — observer сработает, когда вкладка станет видимой, и
  // заодно на ресайз окна/сворачивание сайдбара. Старый observer
  // перерисованного графика отключаем сами — его chartEl уже выкинут из DOM.
  //
  // Заодно — "плотный" режим по числу столбцов: обычный зазор 6px между
  // столбцами (.month-chart) на 730 днях — это ~4400px одних зазоров, график
  // вылезал за край. Решается по ЧИСЛУ столбцов, не по ширине — чтобы
  // раскладка не прыгала на ресайзе и оверлеи (линия остатка, медианы),
  // посчитанные один раз после этой функции, с ней совпадали.
  var AXIS_LABEL_GAP_PX = 8;
  var CHART_DENSE_COLS = 40;
  var CHART_ULTRA_DENSE_COLS = 200;

  function thinAxisLabels(chartEl) {
    var host = chartEl.parentNode;
    if (host._axisLabelsObserver) host._axisLabelsObserver.disconnect();
    var labels = chartEl.querySelectorAll('.month-label');
    chartEl.classList.toggle('month-chart-dense', labels.length >= CHART_DENSE_COLS);
    chartEl.classList.toggle('month-chart-ultra-dense', labels.length >= CHART_ULTRA_DENSE_COLS);
    if (labels.length < 2) return;

    function apply() {
      if (!chartEl.clientWidth) return; // вкладка скрыта — дождёмся, когда станет видимой
      var maxLabelW = 0;
      Array.prototype.forEach.call(labels, function (l) { maxLabelW = Math.max(maxLabelW, l.offsetWidth); });
      // Шаг столбцов (ширина + зазор) — из реальной раскладки, не width/n:
      // зазор между столбцами зависит от плотного режима выше.
      var pitch = labels[1].parentNode.offsetLeft - labels[0].parentNode.offsetLeft;
      if (pitch <= 0) return;
      var step = Math.max(1, Math.ceil((maxLabelW + AXIS_LABEL_GAP_PX) / pitch));
      Array.prototype.forEach.call(labels, function (l, i) {
        l.classList.toggle('month-label-hidden', i % step !== 0);
      });
    }

    apply();
    if (typeof ResizeObserver === 'undefined') return;
    var observer = new ResizeObserver(apply);
    observer.observe(chartEl);
    host._axisLabelsObserver = observer;
  }

  // Медиана — простое arr.slice().sort() по числу; на длинах графика (12-24
  // точки) это дёшево, отдельного алгоритма отбора медианы за O(n) не нужно.
  function median(values) {
    var sorted = values.slice().sort(function (a, b) { return a - b; });
    var n = sorted.length;
    if (!n) return 0;
    var mid = Math.floor(n / 2);
    return n % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  }

  function mean(values) {
    if (!values.length) return 0;
    return values.reduce(function (a, v) { return a + v; }, 0) / values.length;
  }

  // Среднеквадратичное отклонение — ГЕНЕРАЛЬНАЯ дисперсия (делим на n, не на
  // n-1): окно графика — это не выборка из чего-то большего, а вся
  // совокупность, которую видит эта карточка (по прямому запросу —
  // "среднеквадратичное отклонение по обоим показателям в обзор"; полоса
  // ±σ вокруг СРЕДНЕГО, см. её отрисовку — renderStdDevBands). avg —
  // необязательный, чтобы не считать mean() дважды, если он уже под рукой у
  // вызывающего кода.
  function stddev(values, avg) {
    if (!values.length) return 0;
    var m = avg === undefined ? mean(values) : avg;
    var variance = values.reduce(function (a, v) { return a + (v - m) * (v - m); }, 0) / values.length;
    return Math.sqrt(variance);
  }

  // Геометрия "область реальных баров внутри chartEl", общая для оверлеев,
  // что ложатся на ТУ ЖЕ шкалу, что и сами бары (медиана, полоса ±σ) — не
  // на всю высоту chartEl.clientHeight (ниже нее в столбце ещё сидит
  // .month-label, см. подробности в renderMonthlyBalanceLine, у неё
  // геометрия не вынесена сюда — там ещё своя независимая нормализация по
  // min/max с паддингами, общего с этой парой не так много).
  function barsAreaGeometry(chartEl, colSelector) {
    if (!chartEl) return null;
    var cols = chartEl.querySelectorAll(colSelector);
    var w = chartEl.clientWidth, h = chartEl.clientHeight;
    if (!cols.length || !w || !h) return null;
    var barsEl = cols[0].querySelector('.month-bars');
    if (!barsEl) return null;
    var containerRect = chartEl.getBoundingClientRect();
    var barsRect = barsEl.getBoundingClientRect();
    return { w: w, h: h, top: barsRect.top - containerRect.top, bottom: barsRect.bottom - containerRect.top };
  }

  // Пунктирные линии медианы поверх уже отрисованных баров — SVG-оверлей по
  // РЕАЛЬНОМУ layout (см. barsAreaGeometry), значение — в тех же единицах,
  // что и maxVal баров (value/maxVal), без отдельной нормализации по
  // min/max, как у остатка.
  //
  // lines — массив {value, cls} (не фиксированная пара expense/income): на
  // "Обзоре"/"Динамике" их две (расход+доход, cls совпадает с классом бара и
  // .month-chart-median-svg line.<cls> в style.css), на "Категориях во
  // времени" — всего одна серия (расход), вторая линия там попросту не о
  // чем — категория не про доход. Значения уже посчитаны снаружи (см.
  // renderOverviewMonthlyChart/renderDynamicsChart/renderCatsChart — тот же
  // объект уходит и в соответствующий хинт-крестик, чтобы не считать медиану
  // дважды).
  function renderMedianLines(chartEl, colSelector, lines, maxVal) {
    if (!lines.length) return;
    var g = barsAreaGeometry(chartEl, colSelector);
    if (!g) return;

    function y(v) { return g.bottom - Math.min(Math.max(v, 0) / maxVal, 1) * (g.bottom - g.top); }

    var svgLines = lines
      .map(function (ln) {
        var yy = y(ln.value).toFixed(1);
        return '<line class="' + ln.cls + '" x1="0" y1="' + yy + '" x2="' + g.w + '" y2="' + yy + '"></line>';
      })
      .join('');

    var wrap = document.createElement('div');
    wrap.innerHTML = '<svg class="month-chart-median-svg" width="' + g.w + '" height="' + g.h + '">' + svgLines + '</svg>';
    chartEl.appendChild(wrap.firstChild);
  }

  // Полупрозрачная полоса ±σ вокруг среднего — по прямому запросу
  // ("среднеквадратичное отклонение по обоим показателям в обзор"), после
  // обсуждения вариантов — вместо чисел в хинте выбрали именно полосу:
  // "разброс виден на глаз". Та же общая геометрия (barsAreaGeometry), что и
  // у renderMedianLines — полоса и пунктир медианы ложатся на одну шкалу.
  // Рисуется ДО renderMedianLines (см. вызовы) — оба оверлея position:absolute
  // и красятся поверх статичных .month-bar-col независимо от порядка в DOM
  // (так уже работали остаток/медиана), а вот МЕЖДУ СОБОЙ порядок положенных
  // друг на друга position:absolute важен: полоса должна лечь ПОД пунктиром
  // медианы, а не поверх — иначе пунктир потерялся бы под полупрозрачной
  // заливкой. bands — {lo, hi, cls}[], lo/hi уже посчитаны снаружи
  // (mean∓stddev), clamp по 0..maxVal — общий с барами (y() тот же, что в
  // renderMedianLines).
  function renderStdDevBands(chartEl, colSelector, bands, maxVal) {
    if (!bands.length) return;
    var g = barsAreaGeometry(chartEl, colSelector);
    if (!g) return;

    function y(v) { return g.bottom - Math.min(Math.max(v, 0) / maxVal, 1) * (g.bottom - g.top); }

    var rects = bands
      .map(function (b) {
        var yTop = y(b.hi), yBottom = y(b.lo);
        return '<rect class="' + b.cls + '" x="0" y="' + yTop.toFixed(1) + '" width="' + g.w +
          '" height="' + (yBottom - yTop).toFixed(1) + '"></rect>';
      })
      .join('');

    var wrap = document.createElement('div');
    wrap.innerHTML = '<svg class="month-chart-band-svg" width="' + g.w + '" height="' + g.h + '">' + rects + '</svg>';
    chartEl.appendChild(wrap.firstChild);
  }

  // SVG поверх уже отрисованных flex-баров, координаты — из РЕАЛЬНОГО
  // layout (getBoundingClientRect каждого столбца), а не расчёта вручную по
  // ширине/gap/паддингам flex-контейнера — тот же приём "не пересчитывать
  // руками то, что уже посчитал браузер", что и el.clientWidth в
  // squarifyTreemap. Только сама линия + точки — числа теперь в общем хинте
  // (wireMonthlyChartCrosshair), не в title/<title> отдельных элементов.
  //
  // colSelector — класс кликабельных столбцов ЭТОГО графика (".ov-bar-col"
  // на "Обзоре", ".dyn-bar-col" на "Динамике", по прямому запросу — та же
  // линия остатка добавлена и туда): одна функция на оба места, а не две
  // копии одной и той же геометрии под разным именем класса.
  //
  // field/cls (capital-assets, design D6) — какое поле бакета рисовать и
  // какой модификатор класса дать SVG: по умолчанию total_eq (остаток,
  // ликвидные кошельки); вторая линия — capital_eq с классом 'capital'
  // (пунктир). Шкала у каждой линии своя — капитал на порядки больше
  // ликвидных, на общей шкале линия остатка схлопнулась бы.
  function renderMonthlyBalanceLine(chartEl, colSelector, months, balances, field, cls) {
    field = field || 'total_eq';
    if (!chartEl) return;
    var cols = chartEl.querySelectorAll(colSelector);
    var w = chartEl.clientWidth, h = chartEl.clientHeight;
    // Контейнер невидим (см. renderTreemapIfVisible — тот же случай, вкладка
    // ещё не показана) или разметка почему-то разъехалась с данными —
    // рисовать не по чему, оставляем бары без линии, а не кривую линию.
    if (!cols.length || cols.length !== balances.length || !w || !h) return;

    var barsEl = cols[0].querySelector('.month-bars');
    if (!barsEl) return;

    var containerRect = chartEl.getBoundingClientRect();
    // Область, где реально стоят бары (НЕ вся высота .month-chart целиком —
    // ниже неё в том же столбце ещё сидит .month-label, см. её раздел в
    // README, "иногда уходит ниже оси времени"): раньше линия нормализовалась
    // на всю h = chartEl.clientHeight, а .month-bars реально занимает МЕНЬШЕ
    // — остаток близкий к минимуму окна рисовался ниже настоящего низа
    // баров, прямо под подписью месяца. .month-bars — ровно те же
    // getBoundingClientRect(), что и у самих столбцов ниже, не константа "на
    // глаз"; одного столбца достаточно — все .month-bar-col в ряду имеют
    // одинаковую высоту .month-bars (общий .month-chart, общая разметка).
    var barsRect = barsEl.getBoundingClientRect();
    var barsTop = barsRect.top - containerRect.top;
    var barsBottom = barsRect.bottom - containerRect.top;

    var vals = balances.map(function (b) { return parseFloat(b[field]) || 0; });
    var minV = Math.min.apply(null, vals);
    var maxV = Math.max.apply(null, vals);
    var span = maxV - minV || 1; // все 12 остатков равны — не делить на 0, просто ровная линия
    var padTop = 6, padBottom = 6; // небольшой запас сверху/снизу самой области баров

    var points = Array.prototype.map.call(cols, function (col, i) {
      var r = col.getBoundingClientRect();
      var x = r.left - containerRect.left + r.width / 2;
      var norm = (vals[i] - minV) / span; // 0 — минимум окна, 1 — максимум
      var y = barsTop + padTop + (1 - norm) * (barsBottom - barsTop - padTop - padBottom);
      return { x: x, y: y };
    });

    var circles = points
      .map(function (p) {
        return '<circle cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="3"></circle>';
      })
      .join('');
    var polylinePoints = points.map(function (p) { return p.x.toFixed(1) + ',' + p.y.toFixed(1); }).join(' ');

    var wrap = document.createElement('div');
    wrap.innerHTML =
      '<svg class="month-chart-balance-svg' + (cls ? ' month-chart-balance-svg-' + cls : '') +
      '" width="' + w + '" height="' + h + '">' +
      '<polyline points="' + polylinePoints + '"></polyline>' + circles + '</svg>';
    chartEl.appendChild(wrap.firstChild);
  }

  // Линия капитала (capital-assets) — только если хотя бы в одном бакете
  // capital_eq ненулевой; нет поля (старый wallet-report) — линии нет.
  function hasCapitalLine(balances) {
    return !!balances && balances.some(function (b) { return parseFloat(b.capital_eq) > 0 || parseFloat(b.capital_eq) < 0; });
  }

  var CAPITAL_LEGEND_HTML = '<span><span class="legend-dot capital"></span>капитал на конец периода</span>';

  // Крестик-курсор (по прямому запросу — "вместо хинта: наведя мышку
  // вертикальная линия и сразу хинт со значениями, всеми за наведённое
  // время") — ОДИН общий хинт на весь столбец под курсором, а не отдельная
  // нативная всплывашка (title) на каждый бар по отдельности: та появляется
  // с задержкой браузера, эта — сразу при движении мыши. Общий движок для
  // ЛЮБОГО столбчатого графика (.month-chart/.month-bar-col разметка) —
  // tooltipHtml(i) строит содержимое хинта для i-го столбца, сам движок не
  // знает, что внутри (расход/доход/остаток на "Обзоре" и "Динамике",
  // расход по дню недели ниже, и т.д.), а не копия одного и того же кода
  // геометрии под каждый график.
  //
  // Ищет БЛИЖАЙШИЙ столбец к курсору (а не "курсор внутри столбца") — так
  // хинт всегда что-то показывает, даже если мышь на gap между барами или
  // чуть вылезла за край крайнего столбца.
  function wireChartCrosshair(chartEl, colSelector, tooltipHtml) {
    if (!chartEl) return;
    var cols = chartEl.querySelectorAll(colSelector);
    if (!cols.length) return;

    var line = document.createElement('div');
    line.className = 'month-chart-crosshair';
    line.hidden = true;
    var tip = document.createElement('div');
    tip.className = 'month-chart-tooltip';
    tip.hidden = true;
    chartEl.appendChild(line);
    chartEl.appendChild(tip);

    // Пересчитывается на каждое движение мыши, не кэшируется — те же
    // getBoundingClientRect, что и у линии остатка, но здесь дёшево:
    // единицы-десятки столбцов, не сотни.
    chartEl.addEventListener('mousemove', function (ev) {
      var rect = chartEl.getBoundingClientRect();
      var mouseX = ev.clientX - rect.left;
      var bestI = 0, bestDist = Infinity, bestX = 0;
      Array.prototype.forEach.call(cols, function (col, i) {
        var r = col.getBoundingClientRect();
        var x = r.left - rect.left + r.width / 2;
        var dist = Math.abs(x - mouseX);
        if (dist < bestDist) { bestDist = dist; bestI = i; bestX = x; }
      });

      line.style.left = bestX.toFixed(1) + 'px';
      line.hidden = false;

      tip.innerHTML = tooltipHtml(bestI);
      tip.hidden = false;
      // Хинт справа от линии, но не дальше правого края графика (иначе для
      // последних столбцов окна он вылезал бы за пределы карточки) — ширину
      // самого хинта браузер уже посчитал (только что вставили innerHTML),
      // clientWidth здесь настоящий, не расчёт вручную.
      var tipW = tip.clientWidth;
      var left = bestX + 10;
      if (left + tipW > rect.width) left = bestX - tipW - 10;
      tip.style.left = Math.max(0, left).toFixed(1) + 'px';
    });
    chartEl.addEventListener('mouseleave', function () {
      line.hidden = true;
      tip.hidden = true;
    });
  }

  // ОДИН общий хинт на весь столбец (расход, доход, остаток и медиана, если
  // они есть), а не отдельная всплывашка на каждый бар/точку по отдельности.
  // balances — null, если линии остатка ещё/вовсе нет (см. вызов выше) —
  // тогда хинт просто без строки "Остаток"; medians — тот же {expense,
  // income}, что уже ушёл в renderMedianLines (по прямому запросу — "точные
  // числа медиан тоже в хинт", раз сама линия на глаз даёт только форму, а
  // не число). colSelector — тот же смысл, что и в renderMonthlyBalanceLine
  // выше: ".ov-bar-col" на "Обзоре", ".dyn-bar-col" на "Динамике".
  // stdevs — необязательный {expense, income} (σ от среднего, см.
  // renderStdDevBands) — по прямому запросу ("в хинт это отклонение тоже
  // положи") СВОИМИ строками, со значком полосы (.legend-band — тот же
  // цвет, что у самой заливки на графике), а не дописан в строку медианы:
  // так σ читается как отдельная характеристика, а не довесок к медиане, и
  // сам значок отличим от пунктира median на глаз.
  function wireMonthlyChartCrosshair(chartEl, colSelector, months, balances, groupBy, medians, stdevs) {
    var withCapital = hasCapitalLine(balances); // строка «капитал» — только вместе с линией капитала
    wireChartCrosshair(chartEl, colSelector, function (i) {
      var m = months[i];
      var rows =
        '<div class="month-chart-tooltip-row"><span><span class="legend-dot expense"></span>расход</span>' +
        '<b>' + fmtEq(m.expense_eq) + '</b></div>' +
        '<div class="month-chart-tooltip-row"><span><span class="legend-dot income"></span>доход</span>' +
        '<b>' + fmtEq(m.income_eq) + '</b></div>';
      if (balances) {
        var b = balances[i];
        rows += '<div class="month-chart-tooltip-row"><span><span class="legend-dot balance"></span>остаток</span>' +
          '<b>' + (b.incomplete ? '~ ' : '') + fmtEq(b.total_eq) + '</b></div>';
        if (withCapital) {
          rows += '<div class="month-chart-tooltip-row"><span><span class="legend-dot capital"></span>капитал</span>' +
            '<b>' + (b.capital_incomplete ? '~ ' : '') + fmtEq(b.capital_eq) + '</b></div>';
        }
      }
      if (medians) {
        rows +=
          '<div class="month-chart-tooltip-row"><span><span class="legend-line expense"></span>медиана расхода</span>' +
          '<b>' + fmtEq(medians.expense.toFixed(2)) + '</b></div>' +
          '<div class="month-chart-tooltip-row"><span><span class="legend-line income"></span>медиана дохода</span>' +
          '<b>' + fmtEq(medians.income.toFixed(2)) + '</b></div>';
      }
      if (stdevs) {
        rows +=
          '<div class="month-chart-tooltip-row"><span><span class="legend-band expense"></span>σ расхода</span>' +
          '<b>± ' + fmtEq(stdevs.expense.toFixed(2)) + '</b></div>' +
          '<div class="month-chart-tooltip-row"><span><span class="legend-band income"></span>σ дохода</span>' +
          '<b>± ' + fmtEq(stdevs.income.toFixed(2)) + '</b></div>';
      }
      return '<div class="month-chart-tooltip-title">' + escapeHtml(bucketTooltipTitle(m.month_start, groupBy)) +
        '</div>' + rows;
    });
  }

  // Тот же быстрый хинт-крестик, что и на "Расход по месяцам" — по прямому
  // запросу ("хинт на графики всегда такой — быстрый, как в 'Расход по
  // месяцам'"), вместо нативного title с задержкой браузера, который тут
  // был раньше.
  function wireWeekdayChartCrosshair(chartEl, days) {
    wireChartCrosshair(chartEl, '.month-bar-col', function (i) {
      var d = days[i];
      return '<div class="month-chart-tooltip-title">' + escapeHtml(WEEKDAY_ABBR[d.isodow - 1]) + '</div>' +
        '<div class="month-chart-tooltip-row"><span><span class="legend-dot expense"></span>расход</span>' +
        '<b>' + fmtEq(d.expense_eq) + '</b></div>';
    });
  }

  // Тот же стандартный хинт-крестик — по прямому запросу ("Категории по
  // времени" тоже должны показывать линию и детали, как остальные графики):
  // раньше здесь был нативный title (см. историю renderCatsChart) с задержкой
  // браузера, вместо общего движка. monthly/keys — c.monthly/catsBuckets
  // текущей выбранной категории, тот же индекс i, что и у столбцов.
  function wireCatsChartCrosshair(chartEl, monthly, keys, groupBy, catMedian) {
    wireChartCrosshair(chartEl, '.month-bar-col', function (i) {
      var rows = '<div class="month-chart-tooltip-row"><span><span class="legend-dot expense"></span>расход</span>' +
        '<b>' + fmtEq(monthly[i].toFixed(2)) + '</b></div>';
      if (catMedian !== null && catMedian !== undefined) {
        rows += '<div class="month-chart-tooltip-row"><span><span class="legend-line expense"></span>медиана</span>' +
          '<b>' + fmtEq(catMedian.toFixed(2)) + '</b></div>';
      }
      return '<div class="month-chart-tooltip-title">' + escapeHtml(bucketTooltipTitle(keys[i], groupBy)) + '</div>' + rows;
    });
  }

  function renderOverviewWeekdayChart(data) {
    var el = document.getElementById('overview-weekday-chart');
    var days = data.days;
    if (!days.length) {
      el.innerHTML = '<p class="wallet-empty">Нет данных.</p>';
      return;
    }
    var maxVal = 1;
    days.forEach(function (d) { maxVal = Math.max(maxVal, parseFloat(d.expense_eq) || 0); });
    // Своего title у столбца больше нет (та же замена, что и на "Расход по
    // месяцам" — см. wireChartCrosshair): вместо нативной всплывашки с
    // задержкой браузера — общий быстрый хинт-крестик под курсором.
    var bars = days
      .map(function (d) {
        var h = Math.round(((parseFloat(d.expense_eq) || 0) / maxVal) * 100);
        var label = WEEKDAY_ABBR[d.isodow - 1];
        return (
          '<div class="month-bar-col">' +
          '<div class="month-bars"><div class="month-bar expense" style="height:' + h + '%"></div></div>' +
          '<div class="month-label">' + label + '</div></div>'
        );
      })
      .join('');
    el.innerHTML =
      '<div class="month-chart">' + bars + '</div>' +
      (data.incomplete ? '<div class="treemap-note">~ у части дней не нашёлся курс, суммы занижены</div>' : '');
    wireWeekdayChartCrosshair(el.querySelector('.month-chart'), days);
  }

  function renderOverviewBiggestMoves(data) {
    var el = document.getElementById('overview-moves');
    if (!data.rows.length) {
      el.innerHTML =
        '<p class="wallet-empty">Не из чего сравнивать — нет категорий с известной суммой в обоих периодах.</p>';
      return;
    }
    var maxAbs = 1;
    data.rows.forEach(function (r) {
      maxAbs = Math.max(maxAbs, Math.abs(parseFloat(r.amount_now_eq) - parseFloat(r.amount_before_eq)));
    });
    var rows = data.rows
      .map(function (r) {
        var delta = parseFloat(r.amount_now_eq) - parseFloat(r.amount_before_eq);
        var frac = Math.min(100, Math.round((Math.abs(delta) / maxAbs) * 100));
        // Левая половина (--inc-bar, "стали тратить меньше") заполняется при
        // delta<0, правая (--exp-bar, "стали тратить больше") — при delta>0.
        // Тот же приём и цвета, что в дизайне (m.wl/m.wr).
        var leftFill = delta < 0 ? '<div class="move-fill down" style="width:' + frac + '%"></div>' : '';
        var rightFill = delta > 0 ? '<div class="move-fill up" style="width:' + frac + '%"></div>' : '';
        var deltaText = (delta > 0 ? '+' : delta < 0 ? '−' : '') + fmtEq(Math.abs(delta).toFixed(2));
        var deltaCls = delta > 0 ? 'delta-up' : delta < 0 ? 'delta-down' : '';
        return (
          '<div class="move-row">' + categoryIconHtml(r.icon_sha256) +
          '<div class="move-info">' +
          '<div class="move-name">' + escapeHtml(r.account_name) + '</div>' +
          '<div class="move-bar"><div class="move-half left">' + leftFill + '</div>' +
          '<div class="move-divider"></div><div class="move-half right">' + rightFill + '</div></div>' +
          '</div>' +
          '<div class="move-delta ' + deltaCls + '">' + escapeHtml(deltaText) + '</div>' +
          '</div>'
        );
      })
      .join('');
    el.innerHTML =
      '<div class="moves-list">' + rows + '</div>' +
      (data.incomplete
        ? '<div class="treemap-note">~ у части категорий не нашёлся курс в одном из периодов</div>'
        : '');
  }

  // Мини-"Структура" на "Обзоре" — переиспользует уже загруженные данные
  // "Структуры расходов" (lastStructureData, см. refreshStructure), НЕ
  // отдельный запрос: обе вкладки грузятся одновременно при открытии
  // "Отчётов", это просто другое представление тех же данных. Может
  // сработать РАНЬШЕ, чем данные придут (если "Обзор" рисуется первым) —
  // тогда просто оставляет "Загрузка…", refreshStructure() перерисует сама,
  // когда данные будут готовы (см. её конец).
  function renderOverviewMiniStructure() {
    var el = document.getElementById('overview-mini-structure');
    if (!el || !lastStructureData) return;
    var cats = lastStructureData.categories.filter(function (c) {
      return c.amount_eq !== '' && parseFloat(c.amount_eq) > 0;
    });
    if (!cats.length) {
      el.innerHTML = '<p class="wallet-empty">Нет расходов за этот период.</p>';
      return;
    }
    var top = cats.slice(0, 5);
    var segHtml = top
      .map(function (c, i) {
        return (
          '<div title="' + escapeHtml(structureAreaHintTitle(c)) + '" style="width:' + (c.pct || 0) + '%;background:' +
          treemapTileColor(i) + '"></div>'
        );
      })
      .join('');
    var listHtml = top
      .map(function (c, i) {
        return (
          '<div class="mini-struct-row">' +
          '<span class="mini-struct-dot" style="background:' + treemapTileColor(i) + '"></span>' +
          '<span class="mini-struct-name">' + escapeHtml(c.account_name) + '</span>' +
          '<span class="mini-struct-pct">' + (c.pct !== null ? escapeHtml(c.pct) + '%' : '—') + '</span>' +
          '</div>'
        );
      })
      .join('');
    el.innerHTML = '<div class="mini-struct-bar">' + segHtml + '</div><div class="mini-struct-list">' + listHtml + '</div>';
  }

  // "Динамика" (бывш. "Динамика по месяцам", Design/.../Отчёты - веб.dc.html,
  // экран "dyn") — по прямому запросу, с переходом из "Обзора" ("Вся
  // динамика →"). Переименована и генерализована 2026-09-11 (по прямому
  // запросу — "аггрегировать не по месяцам, а по выбранному периоду
  // группировки"): окно графика раньше было ФИКСИРОВАННЫМ (24 месяца,
  // независимо от period-from/-to), теперь это сам выбранный период плюс
  // период сравнения ТОЙ ЖЕ длины перед ним (см. reportsWindowWithComparison
  // выше), разбитый на бакеты дня/недели/месяца — что выбрано в
  // #period-group (groupByValue). Данные — клиентская агрегация плоского
  // operations_for_period (тот же приём, что и у "Категорий", см.
  // sumIncomeExpenseByBucket выше — f_income_expense_by_month умела только
  // "по месяцу", больше не используется здесь); разбор выбранного бакета по
  // категориям — expense_structure_for_period (та же функция, что и вкладка
  // "Структура", cmp — предыдущий бакет) — по-прежнему ни одной новой
  // SQL-функции. Линия "Остаток на конец периода" — тот же приём и общие
  // renderMonthlyBalanceLine/wireMonthlyChartCrosshair, что и на "Обзоре".
  // Без линии "среднее за 3" из дизайна — тот же расход/доход по барам,
  // просто скользящее среднее, на их же шкале не то сравнение, ради
  // которого эта линия вообще нужна.

  var dynBuckets = []; // bucket_start combined-окна [prevFrom..curTo] — см. refreshDynamics
  var dynMonths = []; // {month_start, expense_eq, income_eq} на каждый dynBuckets[i] — см. refreshDynamics
  var dynSelectedMonth = null; // bucket_start ("YYYY-MM-DD") — какой столбец выбран сейчас
  var dynBalances = []; // по одному BalanceReport на каждый dynMonths[i] (см. refreshDynamics) — пусто, пока не дозагрузилось/не удалось
  var dynSplitIndex = 0; // индекс первого "текущего" (не приглушённого) бакета — см. bucketSplitIndex

  function lastDayOfMonth(monthStartStr) {
    var d = new Date(monthStartStr + 'T00:00:00');
    d.setMonth(d.getMonth() + 1);
    d.setDate(0); // 0-е число следующего месяца = последний день этого
    return isoDate(d);
  }

  function shiftMonth(monthStartStr, delta) {
    var d = new Date(monthStartStr + 'T00:00:00');
    d.setMonth(d.getMonth() + delta);
    d.setDate(1);
    return isoDate(d);
  }

  function renderDynamicsChart() {
    var el = document.getElementById('dyn-chart');
    var groupBy = groupByValue();
    var titleEl = document.getElementById('dyn-chart-title');
    if (titleEl) titleEl.textContent = 'Расход и доход по ' + GROUP_UNIT[groupBy].dat_pl;
    if (!dynMonths.length) {
      el.innerHTML = '<p class="wallet-empty">Нет данных.</p>';
      return;
    }
    var maxVal = 1;
    dynMonths.forEach(function (m) {
      maxVal = Math.max(maxVal, parseFloat(m.expense_eq) || 0, parseFloat(m.income_eq) || 0);
    });
    // Ни у одного столбца больше нет своего title — общий хинт под курсором
    // (см. wireMonthlyChartCrosshair) заменяет его целиком, тот же приём,
    // что и на "Обзоре". chart-bar-before — приглушённые столбцы периода
    // сравнения (i < dynSplitIndex, см. refreshDynamics/bucketSplitIndex) —
    // тот же общий класс, что и у "Категорий во времени".
    var bars = dynMonths
      .map(function (m, i) {
        var expH = Math.round(((parseFloat(m.expense_eq) || 0) / maxVal) * 100);
        var incH = Math.round(((parseFloat(m.income_eq) || 0) / maxVal) * 100);
        var label = bucketAxisLabel(m.month_start, groupBy);
        var selectedCls = m.month_start === dynSelectedMonth ? ' selected' : '';
        var beforeCls = i < dynSplitIndex ? ' chart-bar-before' : '';
        return (
          '<div class="month-bar-col dyn-bar-col' + selectedCls + beforeCls + '" data-month="' + m.month_start + '">' +
          '<div class="month-bars">' +
          '<div class="month-bar expense" style="height:' + expH + '%"></div>' +
          '<div class="month-bar income" style="height:' + incH + '%"></div>' +
          '</div>' +
          '<div class="month-label">' + label + '</div>' +
          '</div>'
        );
      })
      .join('');
    var hasBalanceLine = dynBalances.length === dynMonths.length;
    var hasCapital = hasBalanceLine && hasCapitalLine(dynBalances); // см. renderOverviewMonthlyChart
    // Медиана — тот же приём и та же общая пара renderMedianLines/
    // wireMonthlyChartCrosshair, что и на "Обзоре" (см. её раздел выше), по
    // ВСЕМУ окну графика целиком (текущий период + приглушённый период
    // сравнения), не только по текущему — та же логика, что у линии остатка
    // чуть ниже: одна общая шкала на весь ряд бакетов.
    var hasMedianLines = dynMonths.length >= 2;
    var dynMedians = hasMedianLines
      ? {
          expense: median(dynMonths.map(function (m) { return parseFloat(m.expense_eq) || 0; })),
          income: median(dynMonths.map(function (m) { return parseFloat(m.income_eq) || 0; })),
        }
      : null;
    el.innerHTML =
      '<div class="chart-legend"><span><span class="legend-dot expense"></span>расход</span>' +
      '<span><span class="legend-dot income"></span>доход</span>' +
      (hasBalanceLine ? '<span><span class="legend-dot balance"></span>остаток на конец периода</span>' : '') +
      (hasCapital ? CAPITAL_LEGEND_HTML : '') +
      (hasMedianLines
        ? '<span><span class="legend-line expense"></span>медиана расхода</span>' +
          '<span><span class="legend-line income"></span>медиана дохода</span>'
        : '') +
      '</div>' +
      '<div class="month-chart dyn-chart-wide">' + bars + '</div>' +
      (dynSplitIndex > 0
        ? '<div class="treemap-note">Приглушённые столбцы — период сравнения, той же длины, что и выбранный.</div>'
        : '');

    Array.prototype.forEach.call(el.querySelectorAll('.dyn-bar-col'), function (colEl) {
      colEl.addEventListener('click', function () {
        selectDynamicsMonth(colEl.getAttribute('data-month'));
      });
    });

    // Линия "Остаток на конец периода" — по прямому запросу, тот же приём и
    // те же общие renderMonthlyBalanceLine/wireMonthlyChartCrosshair, что и
    // на "Обзоре" (см. её раздел выше про собственную шкалу и общий хинт под
    // курсором вместо title на каждом элементе).
    var chartEl = el.querySelector('.month-chart');
    thinAxisLabels(chartEl); // ДО оверлеев — см. renderOverviewMonthlyChart
    if (hasBalanceLine) renderMonthlyBalanceLine(chartEl, '.dyn-bar-col', dynMonths, dynBalances);
    if (hasCapital) renderMonthlyBalanceLine(chartEl, '.dyn-bar-col', dynMonths, dynBalances, 'capital_eq', 'capital');
    if (hasMedianLines) {
      renderMedianLines(
        chartEl, '.dyn-bar-col',
        [{ value: dynMedians.expense, cls: 'expense' }, { value: dynMedians.income, cls: 'income' }],
        maxVal);
    }
    wireMonthlyChartCrosshair(chartEl, '.dyn-bar-col', dynMonths, hasBalanceLine ? dynBalances : null, groupBy, dynMedians);
  }

  // "Год к году" — по календарному году (по прямому запросу, остаётся как
  // отдельная, ОРТОГОНАЛЬНАЯ витрина независимо от группировки/длины
  // выбранного периода, см. её ответ в диалоге 2026-09-11): группирует
  // dynMonths (теперь — бакеты ЛЮБОЙ длины, см. refreshDynamics) по
  // календарному году простым slice(0,4) года из bucket_start — работает
  // для дня/недели/месяца одинаково, просто "весь год"/"частично" считается
  // не по числу бакетов (у недели/дня их совсем другое количество), а по
  // тому, докуда КАЛЕНДАРНО дотягивается последний бакет года (см.
  // bucketEnd ниже) относительно 31 декабря.
  function renderDynamicsYears() {
    var el = document.getElementById('dyn-years');
    var groupBy = groupByValue();
    var byYear = {};
    dynMonths.forEach(function (m) {
      var y = m.month_start.slice(0, 4);
      byYear[y] = (byYear[y] || 0) + (parseFloat(m.expense_eq) || 0);
    });
    var years = Object.keys(byYear).sort().reverse().slice(0, 3);
    if (!years.length) {
      el.innerHTML = '<p class="wallet-empty">Недостаточно данных.</p>';
      return;
    }
    var maxSum = 1;
    years.forEach(function (y) { maxSum = Math.max(maxSum, byYear[y]); });

    var rows = years
      .map(function (y) {
        var sum = byYear[y];
        var w = Math.round((sum / maxSum) * 100);
        var prevY = String(parseInt(y, 10) - 1);
        var chipHtml = '';
        if (byYear[prevY] !== undefined && byYear[prevY] > 0) {
          chipHtml = kpiChipHtml(String(sum), String(byYear[prevY]), 'down');
        }
        var bucketsOfYear = dynMonths.filter(function (m) { return m.month_start.slice(0, 4) === y; });
        var lastBucketOfYear = bucketsOfYear[bucketsOfYear.length - 1].month_start;
        var isFull = bucketEnd(lastBucketOfYear, groupBy) >= (y + '-12-31');
        var note = isFull ? 'весь год' : ('в выборке по ' + ruShortDate(bucketEnd(lastBucketOfYear, groupBy)));
        return (
          '<div class="dyn-year-row">' +
          '<div class="dyn-year-head"><span class="dyn-year-name">' + escapeHtml(y) + '</span>' +
          '<span class="dyn-year-sub">' + escapeHtml(note) + '</span>' + chipHtml + '</div>' +
          '<div class="dyn-year-bar-row"><div class="dyn-year-bar"><div class="dyn-year-bar-fill" style="width:' +
          w + '%"></div></div><div class="dyn-year-sum">' + fmtEq(sum.toFixed(2)) + '</div></div>' +
          '</div>'
        );
      })
      .join('');
    el.innerHTML = rows;
  }

  function dynStatHtml(label, valueHtml) {
    return (
      '<div class="dyn-stat"><div class="dyn-stat-label">' + escapeHtml(label) + '</div>' +
      '<div class="dyn-stat-value">' + valueHtml + '</div></div>'
    );
  }

  var RU_MONTH_FULL = [
    'январь', 'февраль', 'март', 'апрель', 'май', 'июнь',
    'июль', 'август', 'сентябрь', 'октябрь', 'ноябрь', 'декабрь',
  ];

  function renderDynamicsSelected(monthEntry, structData) {
    var el = document.getElementById('dyn-selected');
    var groupBy = groupByValue();
    var expenseNow = parseFloat(monthEntry.expense_eq) || 0;
    var incomeNow = parseFloat(monthEntry.income_eq) || 0;
    var itog = incomeNow - expenseNow;
    var itogStr = (itog < 0 ? '−' : '') + fmtEq(Math.abs(itog).toFixed(2));

    var prevStart = prevBucketStart(monthEntry.month_start, groupBy);
    var prevEntry = dynMonths.filter(function (m) { return m.month_start === prevStart; })[0];
    var prevChip = prevEntry ? kpiChipHtml(monthEntry.expense_eq, prevEntry.expense_eq, 'down') : '—';

    var catRows = structData.categories
      .slice(0, 6)
      .map(function (c) {
        var pct = c.pct === null || c.pct === undefined ? 0 : c.pct;
        return (
          '<div class="dyn-cat-row" data-account-uuid="' + c.account_uuid + '">' + categoryIconHtml(c.icon_sha256) +
          '<div class="dyn-cat-info"><div class="dyn-cat-name">' + escapeHtml(c.account_name) + '</div>' +
          '<div class="reports-bar"><div class="reports-bar-fill" style="width:' + pct + '%"></div></div></div>' +
          '<div class="dyn-cat-sum">' + formatStructureAmount(c.amount_eq) + '</div>' +
          '<div class="dyn-cat-delta">' + ppDeltaHtml(c.pp_delta) + '</div>' +
          '</div>'
        );
      })
      .join('');

    el.innerHTML =
      '<div class="dyn-sel-name">' + escapeHtml(bucketTooltipTitle(monthEntry.month_start, groupBy)) + '</div>' +
      '<div class="dyn-sel-stats">' +
      dynStatHtml('Расход', fmtEq(monthEntry.expense_eq)) +
      dynStatHtml('Доход', fmtEq(monthEntry.income_eq)) +
      dynStatHtml('Итог', itogStr) +
      dynStatHtml('К пред. периоду', prevChip) +
      '</div>' +
      '<div class="dyn-sel-cats">' +
      (catRows || '<p class="wallet-empty">Нет расходов в этом периоде.</p>') +
      '</div>';

    // Клик по статье — переход на "Список операций", уже отфильтрованный на
    // ЭТОТ бакет и ЭТУ категорию (см. goToOperationsForCategory ниже, рядом
    // с goToMonthDetail — тот же приём "детализации"); границы бакета —
    // явно, а не подразумевая месяц внутри goToOperationsForCategory (та
    // теперь общая для любой группировки, см. её сигнатуру).
    var bucketEndStr = bucketEnd(monthEntry.month_start, groupBy);
    Array.prototype.forEach.call(el.querySelectorAll('.dyn-cat-row'), function (rowEl) {
      rowEl.addEventListener('click', function () {
        goToOperationsForCategory(monthEntry.month_start, bucketEndStr, rowEl.getAttribute('data-account-uuid'));
      });
    });
  }

  // Клик по столбцу графика — единственный НОВЫЙ запрос на этой вкладке
  // (разбор выбранного месяца по категориям); сам график и "Год к году"
  // уже целиком в dynMonths, второй раз не грузятся.
  function selectDynamicsMonth(monthStart) {
    dynSelectedMonth = monthStart;
    renderDynamicsChart(); // перерисовать — подсветить выбранный столбец

    var monthEntry = dynMonths.filter(function (m) { return m.month_start === monthStart; })[0];
    if (!monthEntry) return;

    var detailEl = document.getElementById('dyn-selected');
    detailEl.innerHTML = '<p class="sub">Загрузка…</p>';

    var groupBy = groupByValue();
    var monthEnd = bucketEnd(monthStart, groupBy);
    var prevStart = prevBucketStart(monthStart, groupBy);
    var prevEnd = bucketEnd(prevStart, groupBy);

    fetchReport('expense-structure', {
      from: monthStart + 'T00:00:00', to: monthEnd + 'T23:59:59',
      cmp_from: prevStart + 'T00:00:00', cmp_to: prevEnd + 'T23:59:59',
      eq_currency: eqCurrencyValue(),
    })
      .then(function (data) { if (data) renderDynamicsSelected(monthEntry, data); })
      .catch(function (err) {
        detailEl.innerHTML = reportsErrorHtml('Не удалось загрузить категории периода: ' + err.message);
      });
  }

  function refreshDynamics() {
    var chartEl = document.getElementById('dyn-chart');
    var yearsEl = document.getElementById('dyn-years');
    var selectedEl = document.getElementById('dyn-selected');
    [chartEl, yearsEl, selectedEl].forEach(function (el) { el.innerHTML = '<p class="sub">Загрузка…</p>'; });

    var fromStr = document.getElementById('period-from').value;
    var toStr = document.getElementById('period-to').value;
    var eq = eqCurrencyValue();
    var groupBy = groupByValue();

    // Окно — сам выбранный период плюс период сравнения ТОЙ ЖЕ длины ДО
    // него (по прямому запросу, 2026-09-11) — раньше здесь было
    // ФИКСИРОВАННОЕ окно в 24 месяца [12 сравнения + 12 текущих],
    // независимое от period-from/-to (см. reportsWindowWithComparison
    // выше — тот же computeCmpRange('prev', ...), что и у "Структуры").
    var win = reportsWindowWithComparison(fromStr, toStr);
    dynBuckets = buildBuckets(win.prevFrom, win.curTo, groupBy);
    dynSplitIndex = bucketSplitIndex(dynBuckets, win.curFrom);

    // Клиентская агрегация плоского operations_for_period — та же смена, что
    // и на "Обзоре" выше (f_income_expense_by_month умела только "по
    // месяцу"), см. sumIncomeExpenseByBucket.
    fetchAllOperations({ from: win.prevFrom + 'T00:00:00', to: win.curTo + 'T23:59:59', eq_currency: eq })
      .then(function (data) {
        if (!data) return null;
        var sums = sumIncomeExpenseByBucket(data.operations, dynBuckets, groupBy);
        dynMonths = dynBuckets.map(function (b, i) {
          return { month_start: b, expense_eq: sums.expense[i].toFixed(2), income_eq: sums.income[i].toFixed(2) };
        });
        dynBalances = [];
        renderDynamicsYears();
        if (!dynMonths.length) return renderDynamicsChart();
        // Остаток на конец КАЖДОГО бакета окна — GET /api/reports/balance-series
        // (по прямому запросу, 2026-09-11 — "новое API с шагом, а не вызов с
        // миллионом параметров в GET"): сервер сам строит границы бакетов из
        // from/to/step, тем же алгоритмом, что и клиентский buildBuckets —
        // batch.buckets[i] соответствует dynBuckets[i] один в один, без
        // явного списка дат (раньше — до сотен дат в query-параметре при
        // group-by "день"/"неделя" на широком периоде, упиралось в лимит
        // длины URI на гейтвее, см. историю чата).
        return fetchReport('balance-series', { from: win.prevFrom, to: win.curTo, step: groupBy, eq_currency: eq })
          .then(function (batch) {
            // 401 (renderLogin() уже сработал внутри fetchReport) — рисуем
            // хотя бы бары без линии остатка. batch.buckets[i] — та же форма
            // элемента ({accounts, total_eq, incomplete}), что раньше отдавал
            // batch.dates[i] у balance-at-dates, поэтому остальной код
            // ("Динамики") не меняется вовсе.
            dynBalances = batch ? batch.buckets : [];
            // Автовыбор — последний (самый свежий) бакет окна;
            // renderDynamicsChart() вызывается уже ВНУТРИ selectDynamicsMonth
            // (подсветка столбца, линия остатка и хинт — там же, см. её код).
            selectDynamicsMonth(dynMonths[dynMonths.length - 1].month_start);
          });
      })
      .catch(function (err) {
        chartEl.innerHTML = reportsErrorHtml('Не удалось загрузить динамику: ' + err.message);
      });
  }

  // Клик по столбцу "Расход по месяцам" на "Обзоре" (см.
  // renderOverviewMonthlyChart) — тот же переход, что и кнопка "Вся
  // динамика →", только сразу с выбранным месяцем. pushReportsHistory() (см.
  // ниже, у навигации сайдбара) запоминает состояние "Обзора" ДО перехода —
  // "Назад" вернёт именно фильтр и вкладку, какими они были в момент клика,
  // а не то, что окажется в полях к моменту, когда пользователь решит
  // вернуться (он мог успеть их поменять, разглядывая "Динамику").
  function goToMonthDetail(monthStart) {
    pushReportsHistory();
    switchReportsView('dyn');
    selectDynamicsMonth(monthStart);
  }

  // Клик по статье в разборе выбранного месяца на "Динамике" (см.
  // renderDynamicsSelected) — тот же приём "детализации", что и
  // goToMonthDetail выше: pushReportsHistory() ДО перехода запоминает
  // 'dyn' с фильтром шапки, каким он был у пользователя в этот момент (а
  // не то, во что превратится period-from/to ниже) — "Назад" из "Списка
  // операций" вернёт именно это состояние (см. goReportsBack), а второе
  // "Назад" — уже то, что запомнил сам goToMonthDetail, если в "Динамику"
  // пришли с "Обзора" ("Вся динамика →"/клик по столбцу): история — общий
  // стек на весь раздел "Отчёты", не привязанный к паре вкладок.
  //
  // period-from/to подменяются на границы ИМЕННО этого бакета (from/to —
  // явно от вызывающего, а не lastDayOfMonth() внутри: с группировкой
  // день/неделя/месяц конец периода — не всегда конец календарного месяца,
  // см. bucketEnd, вызывающие — renderDynamicsSelected/wireCatsEvents) —
  // период сравнения/эквивалентная валюта остаются те же, что были в шапке;
  // refreshOperations(categoryUuid) — единственное место, где "Список
  // операций" открывается уже с преднастроенным фильтром по категории,
  // а не с нуля (см. её комментарий).
  function goToOperationsForCategory(fromDateStr, toDateStr, categoryUuid) {
    pushReportsHistory();
    document.getElementById('period-from').value = fromDateStr;
    document.getElementById('period-to').value = toDateStr;
    updatePeriodSummary();
    switchReportsView('ops');
    refreshOperations(categoryUuid);
  }

  // Клик по строке кошелька на "Кошельках и остатках" (см. renderWalletRow) —
  // тот же приём "детализации", что и goToOperationsForCategory выше, только
  // период НЕ подменяется (в отличие от клика по месяцу "Динамики" — там
  // конкретный месяц имел смысл сузить период, здесь пользователь смотрит
  // операции ИМЕННО ТОГО периода, что уже был выбран на "Кошельках").
  function goToOperationsForWallet(walletUuid) {
    pushReportsHistory();
    switchReportsView('ops');
    refreshOperations(null, walletUuid);
  }

  // Один вызов на всё "Обзор" — общие period-from/period-to/eq-currency/
  // structure-cmp-mode (см. renderReports) уже читает refreshStructure() тем
  // же способом, здесь тот же приём просто применён к пяти панелям вместо одной.
  function refreshPeriod() {
    updatePeriodSummary();
    var kpisEl = document.getElementById('overview-kpis');
    var monthlyEl = document.getElementById('overview-monthly-chart');
    var movesEl = document.getElementById('overview-moves');
    var weekdayEl = document.getElementById('overview-weekday-chart');
    [kpisEl, monthlyEl, movesEl, weekdayEl].forEach(function (el) {
      el.innerHTML = '<p class="sub">Загрузка…</p>';
    });

    // Границы дня дописываются здесь, не переносятся на сервер: from/to —
    // обычные timestamp-параметры (см. openapi.yaml), <input type="date">
    // отдаёт только "yyyy-mm-dd" (полночь) — без T23:59:59 конец периода
    // молча исключил бы весь последний день.
    var eq = eqCurrencyValue();
    var fromStr = document.getElementById('period-from').value;
    var toStr = document.getElementById('period-to').value;
    var from = fromStr + 'T00:00:00';
    var to = toStr + 'T23:59:59';
    var groupBy = groupByValue();
    var cmpMode = document.getElementById('structure-cmp-mode').value;
    var cmpRange = computeCmpRange(cmpMode, fromStr, toStr);
    var cmpFrom = cmpRange ? isoDate(cmpRange.from) + 'T00:00:00' : null;
    var cmpTo = cmpRange ? isoDate(cmpRange.to) + 'T23:59:59' : null;

    // "Остаток на конец периода" — f_balance_to_date считает строго ДО даты
    // (см. reports_repo.hpp у balance_to_date), поэтому берём день ПОСЛЕ
    // periodTo, а не сам periodTo — иначе последний день периода бы не вошёл.
    var balanceDate = isoDate(addDays(new Date(toStr + 'T00:00:00'), 1));

    Promise.all([
      fetchReport('income', { from: from, to: to, eq_currency: eq }),
      fetchReport('expense', { from: from, to: to, eq_currency: eq }),
      fetchReport('balance', { date: balanceDate, eq_currency: eq }),
    ])
      .then(function (results) {
        var income = results[0], expense = results[1], balance = results[2];
        if (!income || !expense || !balance) return; // один из трёх — 401, renderLogin() уже вызван внутри fetchReport
        if (!cmpRange) {
          renderOverviewKpis(income, expense, balance, null, null);
          return null;
        }
        return Promise.all([
          fetchReport('income', { from: cmpFrom, to: cmpTo, eq_currency: eq }),
          fetchReport('expense', { from: cmpFrom, to: cmpTo, eq_currency: eq }),
        ]).then(function (cmpResults) {
          renderOverviewKpis(income, expense, balance, cmpResults[0], cmpResults[1]);
        });
      })
      .catch(function (err) {
        kpisEl.innerHTML = reportsErrorHtml('Не удалось загрузить обзор: ' + err.message);
      });

    // Расход по бакетам — по прямому запросу (2026-09-11: "в обзоре почему-то
    // всегда 12 месяцев"): раньше это была ФИКСИРОВАННАЯ витрина "последние
    // 12 месяцев, заканчивая periodTo", НЕЗАВИСИМО от period-from — теперь
    // окно = сам выбранный период (fromStr..toStr), бакеты — по выбранной
    // группировке (#period-group, groupByValue выше). f_income_expense_by_month
    // умела агрегировать только "по месяцу" — заменена клиентской
    // агрегацией плоского operations_for_period (тот же GET
    // /api/reports/operations, что и у "Списка операций"/"Категорий"), см.
    // sumIncomeExpenseByBucket выше — НИ ОДНОЙ новой SQL-функции.
    var overviewBuckets = buildBuckets(fromStr, toStr, groupBy);
    // Окно ЗАПРОСА операций — по прямому запросу ("правь все пункты по
    // нагрузке", дубли широкого окна между Обзором и Динамикой/Категориями):
    // то же prevFrom..curTo, что и у refreshDynamics/refreshCategories ниже
    // (reportsWindowWithComparison), а НЕ узкое fromStr..toStr самого
    // Обзора — при одинаковой строке запроса reportsInFlight (см. fetchReport)
    // отдаёт им ОДИН и тот же промис вместо трёх отдельных прогонов курсорной
    // пагинации по одному и тому же (почти) объёму данных. Агрегация ниже
    // (sumIncomeExpenseByBucket) при этом остаётся над overviewBuckets — тем
    // же УЗКИМ диапазоном, что и раньше: лишние строки периода сравнения она
    // и так молча игнорирует (bucketStart вне overviewBuckets — idx
    // undefined, см. её код), поэтому расширение окна ЗАПРОСА не меняет,
    // что реально попадёт в сами столбцы графика.
    var opsWin = reportsWindowWithComparison(fromStr, toStr);
    fetchAllOperations({ from: opsWin.prevFrom + 'T00:00:00', to: opsWin.curTo + 'T23:59:59', eq_currency: eq })
      .then(function (data) {
        if (!data) return null;
        if (!overviewBuckets.length) return renderOverviewMonthlyChart({ months: [], incomplete: false }, []);
        var sums = sumIncomeExpenseByBucket(data.operations, overviewBuckets, groupBy);
        var chartData = {
          months: overviewBuckets.map(function (b, i) {
            return { month_start: b, expense_eq: sums.expense[i].toFixed(2), income_eq: sums.income[i].toFixed(2) };
          }),
          incomplete: data.incomplete,
        };
        // Остаток на конец КАЖДОГО бакета (по прямому запросу — "линией
        // текущее состояние в эквиваленте") — GET /api/reports/balance-series
        // (по прямому запросу, 2026-09-11 — "новое API с шагом, а не вызов с
        // миллионом параметров в GET"): сервер сам строит границы бакетов из
        // from/to/step, тем же алгоритмом, что и клиентский buildBuckets —
        // batch.buckets[i] соответствует overviewBuckets[i] один в один, без
        // явного списка дат (раньше — до сотен дат при group-by "день" на
        // широком периоде, упиралось в лимит длины URI на гейтвее и падало
        // "Failed to fetch"). Один общий рендер после ответа, не бары сначала
        // и линия следом отдельным заходом — иначе график бы дважды
        // перерисовывался на глазах у пользователя.
        return fetchReport('balance-series', { from: fromStr, to: toStr, step: groupBy, eq_currency: eq })
          .then(function (batch) {
            // 401 (renderLogin() уже сработал внутри fetchReport) — рисуем
            // хотя бы бары без линии, а не оставляем "Загрузка…" висеть
            // навсегда. batch.buckets[i] — та же форма элемента ({accounts,
            // total_eq, incomplete}), что раньше отдавал batch.dates[i] у
            // balance-at-dates, поэтому renderOverviewMonthlyChart дальше не
            // меняется вовсе.
            renderOverviewMonthlyChart(chartData, batch ? batch.buckets : []);
          });
      })
      .catch(function (err) {
        monthlyEl.innerHTML = reportsErrorHtml('Не удалось загрузить расход по периодам: ' + err.message);
      });

    fetchReport('expense-by-weekday', { from: from, to: to, eq_currency: eq })
      .then(function (data) { if (data) renderOverviewWeekdayChart(data); })
      .catch(function (err) {
        weekdayEl.innerHTML = reportsErrorHtml('Не удалось загрузить ритм недели: ' + err.message);
      });

    // "Что изменилось" в принципе не из чего строить без периода сравнения —
    // не шлём запрос вовсе, а не отдаём его серверу отвечать 400.
    document.getElementById('overview-all-changes').hidden = !cmpRange; // «Все изменения →» — только при сравнении
    if (!cmpRange) {
      movesEl.innerHTML =
        '<p class="wallet-empty">Выберите период сравнения выше, чтобы увидеть, что изменилось сильнее всего.</p>';
    } else {
      fetchReport('expense-biggest-moves', {
        from: from, to: to, cmp_from: cmpFrom, cmp_to: cmpTo, eq_currency: eq, limit: 6,
      })
        .then(function (data) { if (data) renderOverviewBiggestMoves(data); })
        .catch(function (err) {
          movesEl.innerHTML = reportsErrorHtml('Не удалось загрузить изменения: ' + err.message);
        });
    }

    refreshStructure();
    refreshDynamics();
    refreshOperations();
    refreshCategories();
    refreshFlow();
    refreshTop();
    refreshCalendar();
    refreshPace();
    refreshHeat();
    refreshRhythm();
    refreshChange();
    refreshCheck();
    refreshWalletBalances();
    refreshCapital();
  }

  // "Список операций" (Design/.../Отчёты - веб (офлайн).html, вид 'ops') —
  // GET /api/reports/operations отдаёт СТРАНИЦАМИ по 1000 (по прямому
  // запросу, 2026-09-12 — "если выбираем 20 лет, то нет необходимости
  // доставать всё"), без поиска/фильтров на сервере (см. reports_repo.hpp,
  // почему) — их делает этот блок над уже загруженными страницами, тем же
  // приёмом, что и design-прототип экрана держит ленту в памяти, просто
  // теперь лента растёт по частям, а не выгружается целиком одним запросом.
  //
  // Раскрытие "хвоста" списка — доскроллом до низа (infinite scroll, по
  // прямому запросу), не кнопкой "Показать ещё": сентинел внизу списка
  // (#ops-sentinel, см. wireOpsInfiniteScroll) сначала раскрывает уже
  // ЗАГРУЖЕННЫЕ, но ещё не показанные строки (opsState.limit += 60 — тот же
  // приём виртуального рендера, что был и раньше, просто без кнопки), а
  // когда локальный запас исчерпан и сервер сообщил has_more — подгружает
  // СЛЕДУЮЩУЮ страницу (см. loadMoreOperations).
  //
  // ВАЖНАЯ ОГОВОРКА (по прямому запросу, осознанно): чипы категорий/
  // кошельков (opsDistinctCategories/opsDistinctWallets) и поиск/фильтр
  // (opsMatchesFilter) построены по ТОМУ, что УЖЕ ЗАГРУЖЕНО (opsAll), а не
  // по всему периоду целиком — раньше, пока /operations отдавал всё одним
  // запросом, это было одно и то же; для широкого периода с узким фильтром
  // это значит, что редкая категория из давно прошедшей, ещё не догруженной
  // страницы не появится в чипах и не найдётся поиском, пока пользователь
  // не долистает до неё — обратная сторона того, что "20 лет" больше не
  // тянутся в браузер одним запросом целиком.

  var RU_MONTH_GEN = [
    'января', 'февраля', 'марта', 'апреля', 'мая', 'июня',
    'июля', 'августа', 'сентября', 'октября', 'ноября', 'декабря',
  ];

  var OPS_TYPES = [['all', 'Все'], ['expense', 'Расход'], ['income', 'Доход'], ['transfer', 'Переводы']];

  // Переоценка капитального актива (kind 'revaluation', change capital-assets):
  // пятый вариант переключателя — только если среди ЗАГРУЖЕННЫХ строк есть
  // хотя бы одна переоценка; на леджере без активов переключатель прежний.
  function opsTypes() {
    var hasReval = opsAll.some(function (r) { return r.kind === 'revaluation'; });
    return hasReval || opsState.type === 'revaluation'
      ? OPS_TYPES.concat([['revaluation', 'Переоценка']])
      : OPS_TYPES;
  }

  // Знак суммы строки: расход «−», доход «+»; переоценка — по направлению
  // (зачисление на актив, to_uuid === wallet_uuid, — вверх, «+»; списание с
  // актива — вниз, «−»); у перевода знака нет.
  function opsRowSign(r) {
    if (r.kind === 'expense') return '−';
    if (r.kind === 'income') return '+';
    if (r.kind === 'revaluation') return r.to_uuid === r.wallet_uuid ? '+' : '−';
    return '';
  }

  // Название строки, когда нет комментария: перевод — «A → B», переоценка —
  // «Переоценка: <актив>», иначе — категория.
  function opsRowTitle(r) {
    if (r.comment) return r.comment;
    if (r.kind === 'transfer') return r.from_name + ' → ' + r.to_name;
    if (r.kind === 'revaluation') return 'Переоценка: ' + r.wallet_name;
    return r.category_name;
  }

  // Операции ВСЕХ уже загруженных страниц (как пришли от сервера, ORDER BY
  // date DESC — тот же порядок, что в SQL, второй раз здесь НЕ сортируется,
  // страницы просто конкатенируются, см. loadMoreOperations) и
  // eq_currency_uuid ответа (нужен opsRowHtml — formatEqAmount сравнивает
  // currency_uuid строки именно с ним). opsState — фильтры/выбранная
  // операция/сколько строк показано; сбрасывается заново в refreshOperations()
  // при каждой новой загрузке периода.
  var opsAll = [];
  var opsIncomplete = false;
  var opsEqCurrencyUuid = '';
  var opsState = { q: '', type: 'all', cat: null, wal: null, sel: null, limit: 60 };

  // Пагинация "Списка операций" — по прямому запросу, см. шапку раздела
  // выше. opsLoadParams — {from, to, eq} ТЕКУЩЕГО периода (loadMoreOperations
  // вызывает /operations с ними же плюс курсор — сам period-from/-to к тому
  // моменту мог уже не совпадать с полями шапки, если пользователь успел их
  // поменять, но ещё не нажал "Обновить", см. refreshPeriod). opsHasMore/
  // opsNextCursor* — эхо последнего ответа сервера (has_more/next_cursor_*).
  // opsFetchingMore — идёт ли прямо сейчас догрузка следующей страницы (и
  // защита от повторного запуска, и переключатель текста в хвосте списка,
  // см. renderOpsList). opsLoadToken растёт на каждый refreshOperations() —
  // ответ догрузки, запущенной ДО смены периода/сброса, игнорируется, если
  // токен уже не совпадает (пользователь мог сменить период, пока страница
  // летела по сети).
  var opsLoadParams = null;
  var opsHasMore = false;
  var opsNextCursorDate = '';
  var opsNextCursorUuid = '';
  var opsFetchingMore = false;
  var opsLoadToken = 0;
  var opsScrollObserver = null; // IntersectionObserver на #ops-sentinel, см. wireOpsInfiniteScroll

  function isoDow(d) {
    var w = d.getDay(); // 0=воскресенье..6=суббота
    return w === 0 ? 7 : w; // 1=понедельник..7=воскресенье, см. WEEKDAY_ABBR (Пн..Вс)
  }

  // Одна операция подходит под фильтры opsState — тем же условием, что
  // opsVals() в дизайне (см. Design/.../Отчёты - веб (офлайн).html): тип,
  // категория, кошелёк (по ЛЮБОЙ стороне проводки — from_uuid/to_uuid
  // заполнены для ЛЮБОГО kind, в отличие от category_uuid/wallet_uuid,
  // пустых у transfer, см. reports_repo.hpp), и текст — по комментарию,
  // категории и обоим счетам сразу.
  function opsMatchesFilter(r) {
    var s = opsState;
    if (s.type !== 'all' && r.kind !== s.type) return false;
    if (s.cat && r.category_uuid !== s.cat) return false;
    if (s.wal && r.from_uuid !== s.wal && r.to_uuid !== s.wal) return false;
    var q = s.q.trim().toLowerCase();
    if (q) {
      var hay = (r.comment + ' ' + r.category_name + ' ' + r.from_name + ' ' + r.to_name).toLowerCase();
      if (hay.indexOf(q) < 0) return false;
    }
    return true;
  }

  // Категории/кошельки для чипов — из ВСЕГО загруженного периода (opsAll), а
  // не из уже отфильтрованных строк: иначе, скажем, выбор типа "Доход" на лету
  // убирал бы чипы категорий, которых в доходе не было, и пользователь терял
  // бы точку возврата к "Все статьи". Тот же принцип, что statичный CATS/WAL
  // в дизайне (там список категорий вообще не зависит от текущей выборки).
  function opsDistinctCategories() {
    var seen = {}, list = [];
    opsAll.forEach(function (r) {
      if (!r.category_uuid || seen[r.category_uuid]) return;
      seen[r.category_uuid] = true;
      list.push({ uuid: r.category_uuid, name: r.category_name, icon: r.icon_sha256 || '' });
    });
    list.sort(function (a, b) { return a.name.localeCompare(b.name, 'ru'); });
    return list;
  }

  // wallet_uuid/wallet_name — единственный кошелёк expense/income (пусто у
  // transfer); у transfer кошелька ДВА, from_uuid/to_uuid — оба реальные
  // кошельки в этом случае (см. reports_repo.hpp).
  function opsDistinctWallets() {
    var seen = {}, list = [];
    function add(uuid, name) {
      if (!uuid || seen[uuid]) return;
      seen[uuid] = true;
      list.push({ uuid: uuid, name: name });
    }
    opsAll.forEach(function (r) {
      if (r.kind === 'transfer') { add(r.from_uuid, r.from_name); add(r.to_uuid, r.to_name); }
      else { add(r.wallet_uuid, r.wallet_name); }
    });
    list.sort(function (a, b) { return a.name.localeCompare(b.name, 'ru'); });
    return list;
  }

  function opsRowKindColor(kind) {
    return kind === 'expense' ? 'var(--exp)' : kind === 'income' ? 'var(--inc)' : 'var(--ink4)';
  }

  // Иконка строки — категории (см. categoryIconHtml) у expense/income; у
  // transfer иконки нет вовсе (нет категории, см. .sql) — кружок с "⇄"
  // чисто на CSS, без картинки.
  function opsRowIconHtml(r) {
    if (r.kind === 'transfer') return '<span class="ops-row-icon ops-row-icon-transfer">⇄</span>';
    if (r.kind === 'revaluation') return '<span class="ops-row-icon ops-row-icon-transfer">⇅</span>';
    return categoryIconHtml(r.icon_sha256, 'ops-row-icon');
  }

  function opsRowHtml(r) {
    var name = opsRowTitle(r);
    var sub = r.kind === 'transfer' ? (r.from_name + ' → ' + r.to_name)
      : r.kind === 'revaluation' ? 'Переоценка · ' + r.wallet_name
      : (r.category_name + ' · ' + r.wallet_name);
    if (sub === name) sub = ''; // transfer без комментария — не повторять один и тот же "A → B" дважды
    var sign = opsRowSign(r);
    return (
      '<div class="ops-row' + (opsState.sel === r.operation_uuid ? ' selected' : '') +
      '" data-ops-action="select-op" data-value="' + r.operation_uuid + '">' +
      opsRowIconHtml(r) +
      '<div class="ops-row-main">' +
      '<div class="ops-row-name">' + escapeHtml(name) + '</div>' +
      (sub ? '<div class="ops-row-sub">' + escapeHtml(sub) + '</div>' : '') +
      '</div>' +
      '<div class="ops-row-time">' + escapeHtml(r.date.slice(11, 16)) + '</div>' +
      '<div class="ops-row-amount">' +
      '<div style="color:' + opsRowKindColor(r.kind) + '">' + sign + fmtNative(r.amount, r.symbol) + '</div>' +
      '<div class="ops-row-eq">' + formatEqAmount(r.currency_uuid, opsEqCurrencyUuid, r.amount_eq) + '</div>' +
      '</div>' +
      '</div>'
    );
  }

  // "Сегодня"/"Вчера" — по РЕАЛЬНОЙ текущей дате (в отличие от дизайна, где
  // это захардкожено на 2026-07-24, см. TODAY в его коде).
  function opsDayLabel(dayStr) {
    var today = isoDate(new Date());
    var yesterday = isoDate(addDays(new Date(), -1));
    if (dayStr === today) return 'Сегодня';
    if (dayStr === yesterday) return 'Вчера';
    var d = new Date(dayStr + 'T00:00:00');
    return d.getDate() + ' ' + RU_MONTH_GEN[d.getMonth()];
  }

  // Строки уже отсортированы по дате убыв. (сервер, см. .sql) — группировка
  // просто идёт по порядку, без повторной сортировки.
  function opsGroupByDay(rows) {
    var groups = [], byDay = {};
    rows.forEach(function (r) {
      var day = r.date.slice(0, 10);
      if (!byDay[day]) {
        byDay[day] = { day: day, items: [], exp: 0, inc: 0 };
        groups.push(byDay[day]);
      }
      byDay[day].items.push(r);
      var eq = parseFloat(r.amount_eq); // "" (курс не нашёлся) -> NaN, isNaN ниже — тихо пропускает, не 0
      if (!isNaN(eq)) {
        if (r.kind === 'expense') byDay[day].exp += eq;
        else if (r.kind === 'income') byDay[day].inc += eq;
      }
    });
    return groups;
  }

  function opsDayGroupHtml(g) {
    var d = new Date(g.day + 'T00:00:00');
    var totals = '';
    if (g.exp) totals += '<span class="ops-day-exp">−' + fmtEq(g.exp.toFixed(2)) + '</span>';
    if (g.inc) totals += '<span class="ops-day-inc">+' + fmtEq(g.inc.toFixed(2)) + '</span>';
    return (
      '<div class="ops-day">' +
      '<div class="ops-day-head">' +
      '<span class="ops-day-name">' + escapeHtml(opsDayLabel(g.day)) + '</span>' +
      '<span class="ops-day-dow">' + WEEKDAY_ABBR[isoDow(d) - 1] + ', ' + d.getFullYear() + '</span>' +
      '<span class="ops-day-totals">' + totals + '</span>' +
      '</div>' +
      g.items.map(opsRowHtml).join('') +
      '</div>'
    );
  }

  // Раскрыт ли фильтр «Операций» на телефоне (по прямому запросу — "при
  // большом числе категорий фильтр широко уходит, и его не свернуть"). Там
  // он стартует свёрнутым в одну строку-сводку (.ops-filter-summary), по тапу
  // раскрывается панелью: чипы переносятся по строкам, длинный список статей
  // прокручивается внутри своей высоты (style.css, "Фильтр операций на
  // телефоне"). На десктопе не читается: там сводка скрыта, панель видна
  // всегда.
  var opsFiltersOpen = false;

  function opsFilterSummaryText(filteredCount) {
    var s = opsState;
    var parts = [];
    var type = opsTypes().filter(function (t) { return t[0] === s.type; })[0];
    if (type && s.type !== 'all') parts.push(type[1]);
    var cat = s.cat && opsDistinctCategories().filter(function (c) { return c.uuid === s.cat; })[0];
    parts.push(cat ? cat.name : 'Все статьи');
    var wal = s.wal && opsDistinctWallets().filter(function (w) { return w.uuid === s.wal; })[0];
    parts.push(wal ? wal.name : 'Все кошельки');
    return parts.join(' · ') + ' · ' + filteredCount;
  }

  function renderOpsFilters(filteredCount) {
    var el = document.getElementById('ops-filters');
    el.classList.toggle('ops-filters-open', opsFiltersOpen);
    var s = opsState;
    var typeButtons = opsTypes().map(function (t) {
      return (
        '<button type="button" class="ops-seg-btn' + (s.type === t[0] ? ' active' : '') +
        '" data-ops-action="type" data-value="' + t[0] + '">' + escapeHtml(t[1]) + '</button>'
      );
    }).join('');
    // Статьи и кошельки — единый выбор «пилюля» (иконка, поиск по буквам): чипами
    // длинный список уезжал за экран.
    var catPill = pillPickerHtml('ops-cat', [{ value: '', label: 'Все статьи', placeholder: true }].concat(
      opsDistinctCategories().map(function (c) { return { value: c.uuid, label: c.name, icon: c.icon }; })), s.cat || '',
      { ariaLabel: 'Статья' });
    var walPill = pillPickerHtml('ops-wal', [{ value: '', label: 'Все кошельки', placeholder: true }].concat(
      opsDistinctWallets().map(function (w) { return { value: w.uuid, label: w.name }; })), s.wal || '',
      { ariaLabel: 'Кошелёк' });

    el.innerHTML =
      '<button type="button" class="ops-filter-summary" data-ops-action="toggle-filters" aria-expanded="' +
      (opsFiltersOpen ? 'true' : 'false') + '">' +
      '<span class="ops-filter-summary-text">' + escapeHtml(opsFilterSummaryText(filteredCount)) + '</span>' +
      '<svg class="currency-picker-arrow" viewBox="0 0 10 6" width="10" height="6" aria-hidden="true">' +
      '<path d="M1 1l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.5" ' +
      'stroke-linecap="round" stroke-linejoin="round"/></svg>' +
      '</button>' +
      '<div class="ops-filter-panel">' +
      '<div class="ops-toolbar-row">' +
      '<div class="ops-seg-group">' + typeButtons + '</div>' +
      '<button type="button" class="link-btn" data-ops-action="clear">Сбросить</button>' +
      '</div>' +
      '<div class="ops-chip-group ops-pill-group">' + catPill + walPill +
      '<span class="ops-count">Найдено ' + filteredCount + '</span>' +
      '</div>' +
      '</div>';
  }

  // Хвост списка — по прямому запросу ("infinite scroll", см. шапку раздела
  // выше): moreLocal>0 — уже ЗАГРУЖЕНО, просто раскрыто меньше (виртуальный
  // рендер, тот же opsState.limit, что и раньше, только без кнопки);
  // opsHasMore — сервер сообщил, что после уже загруженного есть ещё
  // страницы. Пока идёт сетевая догрузка (opsFetchingMore) — текстовый
  // статус вместо сентинела: иначе IntersectionObserver у уже видимого,
  // никуда не девшегося сентинела запустил бы вторую догрузку поверх первой
  // (loadMoreOperations и так защищён флагом, но лишний повторный вызов —
  // не повод не показать пользователю, что список уже грузится).
  function renderOpsList(rows) {
    var el = document.getElementById('ops-list');
    if (!rows.length) {
      el.innerHTML =
        '<p class="wallet-empty">Под фильтры не попала ни одна операция. Снимите часть условий или расширьте период в шапке.</p>';
      observeOpsSentinel();
      return;
    }
    var shown = rows.slice(0, opsState.limit);
    var groups = opsGroupByDay(shown);
    var moreLocal = rows.length > shown.length;
    var tailHtml;
    if (opsFetchingMore) {
      tailHtml = '<div class="ops-list-status">Загрузка ещё…</div>';
    } else if (moreLocal || opsHasMore) {
      tailHtml = '<div class="ops-sentinel" id="ops-sentinel"></div>';
    } else {
      tailHtml = '<div class="ops-list-status">Это все операции периода.</div>';
    }
    el.innerHTML = groups.map(opsDayGroupHtml).join('') + tailHtml;
    observeOpsSentinel();
  }

  function opsTotalsHtml(rows) {
    var exp = 0, inc = 0;
    rows.forEach(function (r) {
      var eq = parseFloat(r.amount_eq);
      if (isNaN(eq)) return;
      if (r.kind === 'expense') exp += eq; else if (r.kind === 'income') inc += eq;
    });
    var net = inc - exp;
    var expCount = rows.filter(function (r) { return r.kind === 'expense'; }).length;
    var prefix = opsIncomplete ? '~ ' : '';
    return (
      '<div class="ops-totals-row"><span>Расход</span><span style="color:var(--exp)">' + prefix + fmtEq(exp.toFixed(2)) + '</span></div>' +
      '<div class="ops-totals-row"><span>Доход</span><span style="color:var(--inc)">' + prefix + fmtEq(inc.toFixed(2)) + '</span></div>' +
      '<div class="ops-totals-row ops-totals-net"><span>Итог</span><span style="color:' + (net >= 0 ? 'var(--inc)' : 'var(--exp)') + '">' +
      prefix + (net < 0 ? '−' : '') + fmtEq(Math.abs(net).toFixed(2)) + '</span></div>' +
      '<div class="ops-totals-row"><span>Средний расход</span><span>' + (expCount ? fmtEq((exp / expCount).toFixed(2)) : '—') + '</span></div>'
    );
  }

  function opsTopCategoriesHtml(rows) {
    var sums = {}, names = {}, icons = {};
    rows.forEach(function (r) {
      if (r.kind !== 'expense' || !r.category_uuid) return;
      var eq = parseFloat(r.amount_eq);
      if (isNaN(eq)) return;
      sums[r.category_uuid] = (sums[r.category_uuid] || 0) + eq;
      names[r.category_uuid] = r.category_name;
      icons[r.category_uuid] = r.icon_sha256;
    });
    var top = Object.keys(sums)
      .map(function (uuid) { return { uuid: uuid, sum: sums[uuid] }; })
      .sort(function (a, b) { return b.sum - a.sum; })
      .slice(0, 5);
    if (!top.length) return '<p class="wallet-empty">Нет расходов в выборке.</p>';
    var maxSum = top[0].sum;
    return top.map(function (t) {
      var pct = Math.round((t.sum / maxSum) * 100);
      return (
        '<div class="ops-top-row" data-ops-action="cat" data-value="' + t.uuid + '">' +
        categoryIconHtml(icons[t.uuid], 'ops-top-icon') +
        '<div class="ops-top-info">' +
        '<div class="ops-top-head"><span class="ops-top-name">' + escapeHtml(names[t.uuid]) +
        '</span><span class="ops-top-sum">' + fmtEq(t.sum.toFixed(2)) + '</span></div>' +
        '<div class="reports-bar"><div class="reports-bar-fill" style="width:' + pct + '%"></div></div>' +
        '</div></div>'
      );
    }).join('');
  }

  function opsSelectedHtml(rows) {
    var sel = opsState.sel ? rows.filter(function (r) { return r.operation_uuid === opsState.sel; })[0] : null;
    if (!sel) return '';
    var name = opsRowTitle(sel);
    var kindLabel = sel.kind === 'expense' ? 'Расход' : sel.kind === 'income' ? 'Доход'
      : sel.kind === 'revaluation' ? 'Переоценка' : 'Перевод';
    var sign = opsRowSign(sel);
    var rows2 = [
      ['Дата', sel.date.slice(8, 10) + ' ' + RU_MONTH_GEN[parseInt(sel.date.slice(5, 7), 10) - 1] + ' ' +
        sel.date.slice(0, 4) + ', ' + sel.date.slice(11, 16)],
      ['Списано с', sel.from_name],
      ['Зачислено на', sel.to_name],
      ['Сумма проводки', groupThousands(sel.amount) + ' ' + sel.symbol],
    ];
    if (sel.comment) rows2.push(['Комментарий', sel.comment]);
    var note = sel.kind === 'transfer'
      ? 'Перевод хранится двумя связанными проводками — по одной на каждый кошелёк, если валюты кошельков различались.'
      : sel.kind === 'revaluation'
        ? 'Переоценка меняет оценку актива и не считается ни доходом, ни расходом. Одна проводка: ' +
          sel.from_name + ' → ' + sel.to_name + '.'
        : 'Одна проводка: ' + sel.from_name + ' → ' + sel.to_name + '.';
    return (
      '<section class="report-section ops-selected">' +
      '<div class="ops-selected-head">' + opsRowIconHtml(sel) +
      '<div><div class="ops-selected-name">' + escapeHtml(name) + '</div>' +
      '<div class="ops-selected-kind">' + kindLabel + '</div></div></div>' +
      '<div class="ops-selected-amount" style="color:' + opsRowKindColor(sel.kind) + '">' + sign + fmtNative(sel.amount, sel.symbol) + '</div>' +
      rows2.map(function (r) {
        return '<div class="ops-selected-row"><span>' + escapeHtml(r[0]) + '</span><span>' + escapeHtml(r[1]) + '</span></div>';
      }).join('') +
      '<div class="ops-selected-note">' + escapeHtml(note) + '</div>' +
      '</section>'
    );
  }

  function renderOpsSidebar(rows) {
    var el = document.getElementById('ops-sidebar');
    el.innerHTML =
      '<section class="report-section"><h2>Итого по фильтру</h2>' + opsTotalsHtml(rows) + '</section>' +
      '<section class="report-section"><h2>Статьи в выборке</h2><div class="ops-top-list">' +
      opsTopCategoriesHtml(rows) + '</div></section>' +
      opsSelectedHtml(rows);
  }

  // Пересчитать/перерисовать всё вью 'ops' из opsAll+opsState — вызывается
  // при ЛЮБОМ изменении фильтров/выбора, без похода в сеть (см. шапку
  // раздела). Сам #ops-search (поле поиска) сюда не входит и не
  // перерисовывается — иначе на каждое нажатие клавиши терялся бы фокус
  // курсора; его 'input'-обработчик (см. wireOpsEvents) сам меняет только
  // opsState.q и зовёт эту функцию.
  function renderOpsBody() {
    if (!document.getElementById('ops-list')) return; // вкладка 'ops' ещё не построена (renderReports() строит все вью сразу, но защититься дешевле, чем предполагать порядок)
    var rows = opsAll.filter(opsMatchesFilter);
    renderOpsFilters(rows.length);
    renderOpsList(rows);
    renderOpsSidebar(rows);
  }

  // Один IntersectionObserver на всё время жизни SPA (тот же приём, что
  // curChartDragWired у графика курса) — #ops-sentinel каждый раз новый
  // DOM-узел (renderOpsList пересоздаёт его через innerHTML), поэтому
  // re-observe нужен после КАЖДОЙ перерисовки списка, а не создание нового
  // Observer'а — см. observeOpsSentinel, вызывается из renderOpsList.
  function wireOpsInfiniteScroll() {
    if (typeof IntersectionObserver === 'undefined') return; // старый браузер — просто без бесконечной подгрузки, конец списка молча не пишется как "это все операции"
    opsScrollObserver = new IntersectionObserver(function (entries) {
      if (entries[0].isIntersecting) onOpsScrollNearEnd();
    });
  }

  // disconnect() ПЕРЕД повторным observe() — старый #ops-sentinel уже вышел
  // из DOM (innerHTML пересоздал список), но без явного disconnect Observer
  // продолжал бы держать его в памяти лишним висячим наблюдением.
  function observeOpsSentinel() {
    if (!opsScrollObserver) return;
    opsScrollObserver.disconnect();
    var sentinel = document.getElementById('ops-sentinel');
    if (sentinel) opsScrollObserver.observe(sentinel);
  }

  // Сентинел внизу списка попал во вьюпорт — сначала раскрыть уже
  // ЗАГРУЖЕННОЕ (дёшево, без сети), и только когда локальный запас
  // исчерпан — идти за следующей страницей на сервер.
  function onOpsScrollNearEnd() {
    if (opsFetchingMore) return;
    var filteredCount = opsAll.filter(opsMatchesFilter).length;
    if (opsState.limit < filteredCount) {
      opsState.limit += 60;
      renderOpsBody();
      return;
    }
    if (opsHasMore) loadMoreOperations();
  }

  // Следующая страница /api/reports/operations — тем же курсором, что вернул
  // предыдущий ответ (opsNextCursorDate/opsNextCursorUuid). opsLoadToken —
  // если пользователь успел сменить период/нажать "Обновить", пока страница
  // летела по сети (refreshOperations уже увеличил токен и начал заново с
  // opsAll = []), этот ответ приехал уже ни к чему не относящимся — не
  // применяем его поверх нового состояния.
  function loadMoreOperations() {
    if (!opsLoadParams || opsFetchingMore || !opsHasMore) return;
    opsFetchingMore = true;
    var token = opsLoadToken;
    renderOpsBody(); // сразу показать "Загрузка ещё…" в хвосте, не дожидаясь сети
    fetchReport('operations', {
      from: opsLoadParams.from, to: opsLoadParams.to, eq_currency: opsLoadParams.eq,
      limit: 1000, cursor_date: opsNextCursorDate, cursor_uuid: opsNextCursorUuid,
    })
      .then(function (data) {
        if (token !== opsLoadToken) return;
        opsFetchingMore = false;
        if (!data) { renderOpsBody(); return; } // 401 — renderLogin() уже сработал внутри fetchReport
        opsAll = opsAll.concat(data.operations);
        if (data.incomplete) opsIncomplete = true;
        opsHasMore = data.has_more;
        opsNextCursorDate = data.has_more ? data.next_cursor_date : '';
        opsNextCursorUuid = data.has_more ? data.next_cursor_uuid : '';
        opsState.limit += 60; // сразу раскрыть хотя бы часть только что подгруженной страницы
        renderOpsBody();
      })
      .catch(function () {
        if (token !== opsLoadToken) return;
        opsFetchingMore = false;
        // Не рушим уже показанный список ошибкой одной догрузки — просто
        // убираем "Загрузка…"; сентинел вернётся, следующий доскролл
        // попробует снова.
        renderOpsBody();
      });
  }

  // Один делегированный обработчик на весь вид — чипы/кнопки/строки
  // перестраиваются на каждый renderOpsBody(), навешивать заново слушатели
  // на каждый элемент после каждой перерисовки было бы и дороже, и хрупче.
  function wireOpsEvents() {
    document.getElementById('view-ops').addEventListener('click', function (ev) {
      var el = ev.target.closest('[data-ops-action]');
      if (!el) return;
      var action = el.getAttribute('data-ops-action');
      var value = el.getAttribute('data-value');
      // Выбор статьи/кошелька на телефоне сворачивает фильтр обратно — как
      // фильтр периода после «Обновить»: раскрытая панель закрывает список.
      // Тип — переключатель из четырёх-пяти кнопок, его щёлкают подряд — не сворачиваем.
      if (action === 'toggle-filters') { opsFiltersOpen = !opsFiltersOpen; }
      else if (action === 'type') { opsState.type = value; opsState.limit = 60; }
      else if (action === 'cat') { opsState.cat = value || null; opsState.limit = 60; opsFiltersOpen = false; }
      else if (action === 'wal') { opsState.wal = value || null; opsState.limit = 60; opsFiltersOpen = false; }
      else if (action === 'clear') { opsState.q = ''; opsState.type = 'all'; opsState.cat = null; opsState.wal = null; opsState.limit = 60; document.getElementById('ops-search').value = ''; }
      else if (action === 'select-op') { opsState.sel = opsState.sel === value ? null : value; }
      else return;
      renderOpsBody();
    });
    document.getElementById('view-ops').addEventListener('change', function (ev) {
      var id = ev.target && ev.target.id;
      if (id !== 'ops-cat' && id !== 'ops-wal') return;
      if (id === 'ops-cat') opsState.cat = ev.target.value || null; else opsState.wal = ev.target.value || null;
      opsState.limit = 60;
      opsFiltersOpen = false; // как после выбора чипа: на телефоне панель сворачивается
      renderOpsBody();
    });
    document.getElementById('ops-search').addEventListener('input', function (ev) {
      opsState.q = ev.target.value;
      opsState.limit = 60;
      renderOpsBody();
    });
  }

  // presetCat — категория, с которой должен открыться список (см.
  // goToOperationsForCategory); во всех остальных вызовах (шапка "Отчётов",
  // "Обновить") аргумент не передаётся, и фильтр по категории, как раньше,
  // сбрасывается вместе со всем остальным opsState.
  function refreshOperations(presetCat, presetWal) {
    var listEl = document.getElementById('ops-list');
    if (!listEl) return;
    listEl.innerHTML = '<p class="sub">Загрузка…</p>';
    document.getElementById('ops-filters').innerHTML = '';
    document.getElementById('ops-sidebar').innerHTML = '';
    // Новый период — прежние фильтры/выбор к нему не привязаны (выбранная
    // операция вообще могла из него выпасть) — тот же принцип, что и сброс
    // opsLimit в дизайне при смене фильтра, только здесь ещё шире. presetWal —
    // клик по строке кошелька на "Кошельках и остатках" (см.
    // goToOperationsForWallet), тот же приём "детализации", что и presetCat.
    opsState = { q: '', type: 'all', cat: presetCat || null, wal: presetWal || null, sel: null, limit: 60 };
    document.getElementById('ops-search').value = '';

    var eq = eqCurrencyValue();
    var from = document.getElementById('period-from').value + 'T00:00:00';
    var to = document.getElementById('period-to').value + 'T23:59:59';
    // Новый период/сброс — предыдущая незавершённая догрузка (loadMoreOperations),
    // если она была в полёте, больше не актуальна: её ответ, когда бы он ни
    // пришёл, сравнит свой захваченный token с НОВЫМ opsLoadToken и не пройдёт.
    opsLoadParams = { from: from, to: to, eq: eq };
    opsHasMore = false;
    opsNextCursorDate = '';
    opsNextCursorUuid = '';
    opsFetchingMore = false;
    var token = ++opsLoadToken;

    // Первая страница — не более 1000 операций (по прямому запросу, "по
    // умолчанию 1000, если 20 лет — не тащить всё"), без курсора; остальные —
    // по доскроллу до низа списка (см. loadMoreOperations/onOpsScrollNearEnd).
    fetchReport('operations', { from: from, to: to, eq_currency: eq, limit: 1000 })
      .then(function (data) {
        if (token !== opsLoadToken) return; // период/фильтр снова сменили, пока эта страница летела
        if (!data) return;
        opsAll = data.operations;
        opsIncomplete = data.incomplete;
        opsEqCurrencyUuid = data.eq_currency_uuid;
        opsHasMore = data.has_more;
        opsNextCursorDate = data.has_more ? data.next_cursor_date : '';
        opsNextCursorUuid = data.has_more ? data.next_cursor_uuid : '';
        renderOpsBody();
      })
      .catch(function (err) {
        if (token !== opsLoadToken) return;
        listEl.innerHTML = reportsErrorHtml('Не удалось загрузить список операций: ' + err.message);
      });
  }

  // "Структура расходов" (servers/Design/.../Отчёты - веб.dc.html, экран
  // "структура") — GET /api/reports/expense-structure (wallet-api,
  // reports_repo.cpp::expense_structure_for_period). В отличие от дизайна —
  // без переключателя "Категории/Группы": в реальной схеме БД (account) нет
  // понятия "группа категории", категории плоские (см. чат) — и без
  // treemap-карты, простой список с полосой доли (та же экономия усилий,
  // что и остальной этот экран: без внешних библиотек, без отдельной
  // дизайн-системы Organic из макета).

  // Период сравнения ВЫЧИСЛЯЕТ фронтенд (сервису отдаются уже готовые
  // cmp_from/cmp_to, см. openapi.yaml) — "предыдущий период" и "год назад"
  // из дизайна. from/to — как раз "yyyy-mm-dd" из <input type="date">.
  function computeCmpRange(mode, fromDateStr, toDateStr) {
    if (mode === 'none') return null;
    var from = new Date(fromDateStr + 'T00:00:00');
    var to = new Date(toDateStr + 'T00:00:00');
    if (mode === 'year') {
      var yf = new Date(from.getTime());
      yf.setFullYear(yf.getFullYear() - 1);
      var yt = new Date(to.getTime());
      yt.setFullYear(yt.getFullYear() - 1);
      return { from: yf, to: yt };
    }
    // 'prev' — тот же по длине период, вплотную ПЕРЕД from (граница from
    // включительна, поэтому "день перед from", а не сам from).
    var durationMs = to.getTime() - from.getTime();
    var dayMs = 24 * 60 * 60 * 1000;
    var cmpTo = new Date(from.getTime() - dayMs);
    var cmpFrom = new Date(cmpTo.getTime() - durationMs);
    return { from: cmpFrom, to: cmpTo };
  }

  // ЛОКАЛЬНЫЕ компоненты даты (getFullYear/getMonth/getDate), НЕ toISOString()
  // (по прямому запросу, 2026-09-12 — расследование "Обзор... рисует
  // большое количество сентябрей"): весь остальной код модуля строит Date
  // из локальной полуночи (new Date(str + 'T00:00:00'), БЕЗ 'Z' — см.
  // shiftMonth/lastDayOfMonth/isoWeekMonday/shiftYear/addDays и далее), а
  // toISOString() отдаёт UTC. В любом часовом поясе ВОСТОЧНЕЕ UTC (Европа,
  // Москва и т.п. — положительный оффсет) локальная полночь пересчитывается
  // в UTC как "вчера вечером", и .slice(0,10) молча откатывает дату на
  // день назад — старый isoDate(d) был НЕ функцией "формат ISO", а функцией
  // "минус один день почти везде, кроме UTC+0/западных поясов".
  //
  // В одиночном вызове (shiftMonth(x, -1) и т.п.) это давало на день не ту
  // дату — заметно, но терпимо. В buildBuckets/nextBucketStart, где
  // shiftMonth зовётся ПО КРУГУ (выход одного вызова — вход следующего),
  // ошибка не гасла, а НАКАПЛИВАЛАСЬ до неподвижной точки: shiftMonth,
  // однажды докатившись до "YYYY-MM-30" (последний день месяца ДО
  // задуманного), на каждой следующей итерации снова возвращал ТУ ЖЕ
  // дату — bucketStart застревал на одном и том же месяце (в это лето —
  // сентябрь) до guard-предохранителя (5000 итераций), рисуя тысячи
  // одинаковых столбцов "сен" вместо честной последовательности месяцев.
  //
  // Фикс — формат из ЛОКАЛЬНЫХ полей Date, тот же тайм-зон, в котором d была
  // построена везде в этом модуле: isoDate(new Date(str+'T00:00:00')) снова
  // честная тождественная функция для ЛЮБОГО часового пояса, не только UTC.
  function isoDate(d) {
    var m = d.getMonth() + 1;
    var day = d.getDate();
    return d.getFullYear() + '-' + (m < 10 ? '0' : '') + m + '-' + (day < 10 ? '0' : '') + day;
  }

  // --- Группировка графиков по бакетам (день/неделя/месяц/год) -----------
  // По прямому запросу (2026-09-11): "Обзор" (Расход по месяцам), "Динамика"
  // (бывш. "Динамика по месяцам") и "Категории во времени" раньше каждый жил
  // на своём фиксированном окне (12/24 месяца), НЕЗАВИСИМО от выбранного
  // period-from/-to — теперь все три строятся из ОДНОГО и того же реального
  // интервала фильтра, разбитого на бакеты выбранной длины (#period-group,
  // groupByValue ниже). НИ ОДНОЙ новой SQL-функции — f_income_expense_by_month
  // умеет группировать только по месяцу, поэтому "Обзор"/"Динамика" тоже
  // переведены на клиентскую агрегацию плоского operations_for_period, тем же
  // приёмом, что уже был у "Категорий" (см. buildCatsFromOperations ниже).

  function groupByValue() {
    var el = document.getElementById('period-group');
    return (el && el.value) || 'month';
  }

  // Понедельник ISO-недели, содержащей dateStr — тот же локально-временной
  // приём (new Date(str+'T00:00:00'), без 'Z'), что и everywhere в этом
  // модуле (shiftMonth/lastDayOfMonth) — не смешивать с UTC-разбором.
  function isoWeekMonday(dateStr) {
    var d = new Date(dateStr + 'T00:00:00');
    var dow = (d.getDay() + 6) % 7; // Пн=0..Вс=6 (getDay() отдаёт Вс=0..Сб=6)
    d.setDate(d.getDate() - dow);
    return isoDate(d);
  }

  // Начало бакета, которому принадлежит dateStr, и начало СЛЕДУЮЩЕГО бакета
  // той же группировки — пара примитивов, из которых строится всё остальное
  // ниже (buildBuckets/bucketEnd).
  function shiftYear(dateStr, delta) {
    var d = new Date(dateStr + 'T00:00:00');
    d.setFullYear(d.getFullYear() + delta);
    return isoDate(d);
  }

  function bucketStart(dateStr, groupBy) {
    if (groupBy === 'day') return dateStr;
    if (groupBy === 'week') return isoWeekMonday(dateStr);
    if (groupBy === 'year') return dateStr.slice(0, 4) + '-01-01';
    return dateStr.slice(0, 7) + '-01'; // 'month'
  }

  function nextBucketStart(bucketStartStr, groupBy) {
    if (groupBy === 'day') return isoDate(addDays(new Date(bucketStartStr + 'T00:00:00'), 1));
    if (groupBy === 'week') return isoDate(addDays(new Date(bucketStartStr + 'T00:00:00'), 7));
    if (groupBy === 'year') return shiftYear(bucketStartStr, 1);
    return shiftMonth(bucketStartStr, 1);
  }

  function bucketEnd(bucketStartStr, groupBy) {
    return isoDate(addDays(new Date(nextBucketStart(bucketStartStr, groupBy) + 'T00:00:00'), -1));
  }

  // Начало ПРЕДЫДУЩЕГО бакета той же группировки — "К пред. периоду"
  // на "Динамике" (renderDynamicsSelected) и разбор соседнего бакета по
  // категориям (selectDynamicsMonth), тот же смысл, что раньше был у
  // shiftMonth(-1), но для любой группировки, не только месяца.
  function prevBucketStart(bucketStartStr, groupBy) {
    if (groupBy === 'day') return isoDate(addDays(new Date(bucketStartStr + 'T00:00:00'), -1));
    if (groupBy === 'week') return isoDate(addDays(new Date(bucketStartStr + 'T00:00:00'), -7));
    if (groupBy === 'year') return shiftYear(bucketStartStr, -1);
    return shiftMonth(bucketStartStr, -1);
  }

  // Список начал бакетов, календарно покрывающих [fromIso, toIso] целиком —
  // первый/последний бакет может частично выходить за границы интервала
  // (тот же смысл, что раньше был у частичного крайнего месяца окна
  // "Категорий"/"Динамики") — данные в них всё равно уже отрезаны сервером
  // по from/to, лишнего не покажет. guard — предохранитель от зависания на
  // испорченных датах, реальные окна на 1-2 порядка короче.
  function buildBuckets(fromIso, toIso, groupBy) {
    var buckets = [];
    var cur = bucketStart(fromIso, groupBy);
    var guard = 0;
    while (cur <= toIso && guard < 5000) {
      buckets.push(cur);
      cur = nextBucketStart(cur, groupBy);
      guard++;
    }
    return buckets;
  }

  // Индекс первого бакета, относящегося уже к "текущему" периоду (не к
  // периоду сравнения) — граница проходит вплотную ПЕРЕД curFromIso (см.
  // computeCmpRange('prev', ...) выше), поэтому первый бакет с
  // start >= curFromIso и есть первый "живой" (не приглушённый) столбец.
  function bucketSplitIndex(buckets, curFromIso) {
    for (var i = 0; i < buckets.length; i++) {
      if (buckets[i] >= curFromIso) return i;
    }
    return buckets.length;
  }

  // Короткая подпись бакета под столбцом графика — месяц как и раньше
  // (MONTH_ABBR + год на январе), день/неделя — "дд.мм" (компактно: год
  // почти никогда не влезает рядом с полосой из полусотни/трёх сотен подписей).
  function bucketAxisLabel(bucketStartStr, groupBy) {
    if (groupBy === 'year') return bucketStartStr.slice(0, 4);
    if (groupBy === 'month') {
      var mn = parseInt(bucketStartStr.slice(5, 7), 10) - 1;
      var yr = bucketStartStr.slice(2, 4);
      return MONTH_ABBR[mn] + (mn === 0 ? " '" + yr : '');
    }
    return bucketStartStr.slice(8, 10) + '.' + bucketStartStr.slice(5, 7);
  }

  function ruShortDate(iso) {
    return iso.slice(8, 10) + '.' + iso.slice(5, 7) + '.' + iso.slice(0, 4);
  }

  // Полная подпись бакета для хинта-крестика (wireMonthlyChartCrosshair) —
  // месяц целиком с годом, как и раньше; неделя — диапазон "с ... по ...";
  // день — число + месяц в родительном падеже + год (тот же RU_MONTH_GEN,
  // что и у дат операций в "Списке операций", см. opsDayLabel). RU_MONTH_FULL/
  // RU_MONTH_GEN — var'ы, объявленные ниже по файлу, но заполняются ДО
  // первого реального вызова этой функции (весь верхнеуровневый код модуля
  // отрабатывает целиком при загрузке страницы, раньше первого рендера).
  function bucketTooltipTitle(bucketStartStr, groupBy) {
    if (groupBy === 'year') return bucketStartStr.slice(0, 4) + ' год';
    if (groupBy === 'month') {
      var mn = parseInt(bucketStartStr.slice(5, 7), 10) - 1;
      return RU_MONTH_FULL[mn] + ' ' + bucketStartStr.slice(0, 4);
    }
    if (groupBy === 'week') {
      return ruShortDate(bucketStartStr) + ' – ' + ruShortDate(bucketEnd(bucketStartStr, groupBy));
    }
    var d = parseInt(bucketStartStr.slice(8, 10), 10);
    var mn2 = parseInt(bucketStartStr.slice(5, 7), 10) - 1;
    return d + ' ' + RU_MONTH_GEN[mn2] + ' ' + bucketStartStr.slice(0, 4);
  }

  // Грамматические формы единицы группировки — дательный мн.ч. ("Расход по
  // месяцам/неделям/дням"), винительный ("В среднем в месяц/неделю/день"),
  // родительный ("Максимум месяца/недели/дня") — три места, где раньше было
  // зашито слово "месяц" в нужном падеже буквально в разметке.
  var GROUP_UNIT = {
    day: { dat_pl: 'дням', acc: 'день', gen: 'дня' },
    week: { dat_pl: 'неделям', acc: 'неделю', gen: 'недели' },
    month: { dat_pl: 'месяцам', acc: 'месяц', gen: 'месяца' },
    year: { dat_pl: 'годам', acc: 'год', gen: 'года' },
  };

  // Сумма расхода/дохода по бакетам — общий приём для "Обзора" и "Динамики"
  // (обе теперь строятся из плоского operations_for_period, а не из
  // f_income_expense_by_month — та не умеет группировать иначе, чем по
  // месяцу). rows — тот же amount_eq/date/kind, что и в
  // buildCatsFromOperations ниже (тот же эндпоинт и форма строки).
  function sumIncomeExpenseByBucket(rows, buckets, groupBy) {
    var idxByStart = {};
    buckets.forEach(function (b, i) { idxByStart[b] = i; });
    var expense = buckets.map(function () { return 0; });
    var income = buckets.map(function () { return 0; });
    rows.forEach(function (r) {
      var eq = parseFloat(r.amount_eq);
      if (isNaN(eq)) return; // курс не нашёлся — та же тихая пропажа строки, что и в buildCatsFromOperations
      var idx = idxByStart[bucketStart(r.date.slice(0, 10), groupBy)];
      if (idx === undefined) return; // теоретически невозможно (сервер уже отрезал по from/to), но не роняем агрегацию
      if (r.kind === 'expense') expense[idx] += eq;
      else if (r.kind === 'income') income[idx] += eq;
    });
    return { expense: expense, income: income };
  }

  // Общее окно "текущий выбранный период + такой же по длине период ДО
  // него" — по прямому запросу (2026-09-11): "Динамика" и "Категории во
  // времени" раньше сравнивали с фиксированными 12 месяцами ДО текущих 12,
  // теперь — с периодом ТОЙ ЖЕ длины, что и сам выбранный интервал (тот же
  // computeCmpRange('prev', ...), что уже используют "Структура"/"Обзор").
  function reportsWindowWithComparison(fromStr, toStr) {
    var cmp = computeCmpRange('prev', fromStr, toStr);
    return { prevFrom: isoDate(cmp.from), prevTo: isoDate(cmp.to), curFrom: fromStr, curTo: toStr };
  }

  // amount_eq категории — НЕ через formatEqAmount(): там разметка "≈"
  // держится на currency_uuid ОДНОЙ строки против eq_currency_uuid ответа, а
  // здесь строка — это уже СУММА (возможно) нескольких валют кошелька за
  // категорию (см. reports_repo.hpp, expense_by_category_for_period) —
  // отдельного currency_uuid у неё просто нет. "~" остаётся — так же, как и
  // везде, означает "курса не нашлось" (пустая строка на этом поле, не
  // JSON null — см. db.cpp, "SQL NULL -> \"\"").
  function formatStructureAmount(amountEq) {
    if (amountEq === '') return '<span class="eq-missing">~</span>';
    return fmtEq(amountEq);
  }

  function pctText(pct) {
    return pct === null || pct === undefined ? '—' : escapeHtml(pct) + '%';
  }

  function ppDeltaHtml(pp) {
    if (pp === null || pp === undefined) return '—';
    var v = parseFloat(pp);
    var cls = v > 0 ? 'delta-up' : v < 0 ? 'delta-down' : '';
    var sign = v > 0 ? '+' : '';
    return '<span class="' + cls + '">' + sign + escapeHtml(pp) + ' п.п.</span>';
  }

  // "Карта расходов" (treemap) — Design/.../Отчёты - веб.dc.html, панель
  // слева на экране "структура" (strTiles). Дизайн подгонял прямоугольники
  // руками под 17 придуманных категорий; здесь настоящий squarified-
  // алгоритм (Bruls/Huizing/van Wijk, 1999) — тот же принцип, что и в d3/
  // большинстве библиотек treemap: строит ряды плиток так, чтобы минимизировать
  // худшее соотношение сторон в ряду, а не просто нарезает полосы по величине.
  // Работает под ЛЮБОЕ число категорий и реальную ширину контейнера — не
  // квадратные проценты, а настоящие px (см. layoutTreemap ниже, зачем).

  // Палитра — 12 цветов PALS.Терракота из дизайна (тот же файл), чтобы
  // плитки выглядели так же, как в макете. Присваивается по порядковому
  // номеру категории в отсортированном (desc по сумме) списке —
  // детерминированно, но не привязано к КОНКРЕТНОЙ категории (в реальных
  // данных их может быть сколько угодно, в отличие от 12 придуманных в
  // макете; при >12 категориях цвета просто повторяются).
  var TREEMAP_PALETTE = [
    '#c67139', '#8c491a', '#dd9257', '#a1552a', '#e8b483', '#7a8a5e',
    '#9fae7f', '#5f6e47', '#c9a06f', '#b07a4a', '#8a6b4e', '#d8c3a0',
  ];

  function treemapTileColor(index) {
    return TREEMAP_PALETTE[index % TREEMAP_PALETTE.length];
  }

  // Хинт (title) для любой "безмолвной" области доли категории — плитки
  // карты расходов и сегмента мини-"Структуры" на "Обзоре": обе рисуют
  // только цвет (плитка — ещё и подписи, если хватает места, сегмент —
  // вовсе ничего), сумму и точный процент видно лишь при наведении.
  function structureAreaHintTitle(c) {
    return c.account_name + ' — ' + fmtEq(c.amount_eq) +
      (c.pct !== null && c.pct !== undefined ? ' (' + c.pct + '%)' : '');
  }

  // Относительная яркость (ITU-R BT.601) — палитра выше вперемешку тёмная
  // (#8c491a) и бледная (#d8c3a0, #e8b483): один on-color на все плитки,
  // как в дизайне, дал бы нечитаемый текст на светлых. Порог 0.6 — эмпирика,
  // не стандарт (формального WCAG-расчёта контраста здесь нет).
  function isDarkColor(hex) {
    var r = parseInt(hex.slice(1, 3), 16);
    var g = parseInt(hex.slice(3, 5), 16);
    var b = parseInt(hex.slice(5, 7), 16);
    return (0.299 * r + 0.587 * g + 0.114 * b) / 255 < 0.6;
  }

  // "1 категория / 2 категории / 5 категорий" — стандартные русские формы
  // множественного числа по остатку от 10/100.
  function pluralRu(n, forms) {
    var mod10 = n % 10;
    var mod100 = n % 100;
    if (mod10 === 1 && mod100 !== 11) return forms[0];
    if (mod10 >= 2 && mod10 <= 4 && (mod100 < 10 || mod100 >= 20)) return forms[1];
    return forms[2];
  }

  // Итеративная версия squarify — на каждом шаге откусывает от прямоугольника
  // (x,y,w,h) одну "строку" плиток вдоль его КОРОТКОЙ стороны (side), набирая
  // в неё элементы по порядку, пока добавление очередного не ухудшает худшее
  // соотношение сторон в строке (worstRatio) — тогда строка закрывается,
  // выкладывается, и алгоритм повторяется для оставшегося прямоугольника.
  // values — площади ещё не переведены: масштаб (w*h)/total переводит суммы
  // категорий в px² так, чтобы плитки заполнили контейнер БЕЗ зазоров.
  function squarifyTreemap(values, w, h) {
    var total = 0;
    for (var i = 0; i < values.length; i++) total += values[i];
    if (total <= 0 || w <= 0 || h <= 0) return [];
    var scale = (w * h) / total;
    var items = values.map(function (v, idx) { return { index: idx, area: v * scale }; });

    function worstRatio(areas, side) {
      var sum = 0, max = areas[0], min = areas[0];
      areas.forEach(function (a) {
        sum += a;
        if (a > max) max = a;
        if (a < min) min = a;
      });
      var sideSq = side * side;
      return Math.max((sideSq * max) / (sum * sum), (sum * sum) / (sideSq * min));
    }

    var out = [];
    var x = 0, y = 0; // левый верхний угол ЕЩЁ НЕ занятого остатка контейнера
    var remaining = items;
    while (remaining.length) {
      var side = Math.min(w, h);
      var row = [remaining[0]];
      var rowAreas = [remaining[0].area];
      var k = 1;
      while (k < remaining.length) {
        var candidateAreas = rowAreas.concat([remaining[k].area]);
        if (worstRatio(candidateAreas, side) <= worstRatio(rowAreas, side)) {
          row.push(remaining[k]);
          rowAreas = candidateAreas;
          k++;
        } else break;
      }
      var rowSum = 0;
      rowAreas.forEach(function (a) { rowSum += a; });

      if (w >= h) {
        // Широкий остаток — строка ложится ВЕРТИКАЛЬНОЙ полосой слева, во
        // всю текущую высоту h; плитки внутри неё — друг под другом.
        var rowW = rowSum / h;
        var cy = y;
        row.forEach(function (it) {
          var itemH = it.area / rowW;
          out.push({ index: it.index, x: x, y: cy, w: rowW, h: itemH });
          cy += itemH;
        });
        x += rowW;
        w -= rowW;
      } else {
        // Высокий остаток — строка ложится ГОРИЗОНТАЛЬНОЙ полосой сверху,
        // во всю текущую ширину w; плитки внутри неё — друг за другом.
        var rowH = rowSum / w;
        var cx = x;
        row.forEach(function (it) {
          var itemW = it.area / rowH;
          out.push({ index: it.index, x: cx, y: y, w: itemW, h: rowH });
          cx += itemW;
        });
        y += rowH;
        h -= rowH;
      }
      remaining = remaining.slice(row.length);
    }
    return out;
  }

  // Высота карты — переменная, её выставляет treemapHeight() инлайн-стилем
  // перед каждой раскладкой. Нижняя граница — min-height из style.css
  // (.treemap-container: 380px, на телефоне 300px) — читается из computed
  // style, чтобы граница жила в ОДНОМ месте: раньше JS считал плитки на
  // фиксированные 380px, а CSS на телефоне давал контейнеру 300px, и нижний
  // ряд плиток обрезался. Fallback — когда стилей нет (jsdom-харнесс).
  var TREEMAP_FALLBACK_MIN_HEIGHT = 380;
  // Ширина, на которой минимальной высоты "хватает": уже неё карта растёт
  // в высоту обратно пропорционально ширине — площадь плиток сохраняется, и
  // при сужении окна плитки уходят вниз, а не сплющиваются в столбики.
  var TREEMAP_REF_WIDTH = 560;
  // Потолок — 2 минимальные высоты: длинный список категорий справа не
  // должен растягивать карту на несколько экранов.
  var TREEMAP_MAX_HEIGHT_FACTOR = 2;

  // Две причины расти выше минимума, берётся бо́льшая:
  //  1) узкий контейнер — площадь (см. TREEMAP_REF_WIDTH);
  //  2) двухколоночная раскладка — колонка "Категории" справа выше карты,
  //     и под картой оставалась пустота: тянем карту до низа соседней
  //     колонки. В одну колонку (<900px, см. .structure-grid) соседняя секция
  //     стоит НИЖЕ — её высота карте не указ (сравниваем offsetTop, а не
  //     дублируем брейкпоинт из CSS).
  function treemapHeight(el, w) {
    var minH = parseFloat(window.getComputedStyle(el).minHeight) || TREEMAP_FALLBACK_MIN_HEIGHT;
    var h = minH * Math.max(1, TREEMAP_REF_WIDTH / w);
    var section = el.closest('.report-section');
    var neighbour = section && section.nextElementSibling;
    if (neighbour && neighbour.offsetTop === section.offsetTop) {
      // Заголовок и подпись под картой — то, что секция добавляет к карте.
      var chrome = section.offsetHeight - el.offsetHeight;
      h = Math.max(h, neighbour.offsetHeight - chrome);
    }
    return Math.round(Math.min(minH * TREEMAP_MAX_HEIGHT_FACTOR, Math.max(minH, h)));
  }

  // Перерисовка карты на ресайз окна и сворачивание сайдбара. Раньше карта
  // строилась по ширине один раз, и при сужении правая часть плиток уезжала
  // под колонку "Категории" (обрезалась overflow:hidden). Реагируем ТОЛЬКО на
  // смену ширины: высоту контейнеру выставляем мы сами, и без этой проверки
  // observer зациклился бы на собственной перерисовке. Ширина 0 — вкладку
  // скрыли (display:none), её покажет switchReportsView. Observer вешается
  // один раз на элемент: renderReports пересоздаёт разметку — новый элемент
  // получит свой, старый уйдёт вместе с DOM-узлом.
  function observeTreemapWidth(el) {
    if (el._treemapObserver || typeof ResizeObserver === 'undefined') return;
    el._treemapObserver = new ResizeObserver(function () {
      var w = el.clientWidth;
      if (!w || w === el._treemapW) return;
      renderTreemapIfVisible();
    });
    el._treemapObserver.observe(el);
  }

  // Кэш последнего ответа /api/reports/expense-structure — нужен, чтобы
  // перерисовать карту РЕАЛЬНОЙ шириной контейнера в момент, когда вкладка
  // "Структура" становится видимой (см. renderTreemapIfVisible ниже): пока
  // #view-struct скрыт атрибутом hidden (display:none), el.clientWidth равен
  // 0 — построить по нему карту нельзя, а без кэша пришлось бы гонять сеть
  // заново при каждом переключении вкладки.
  var lastStructureData = null;

  function renderTreemap(categories) {
    var el = document.getElementById('structure-treemap');
    var noteEl = document.getElementById('structure-treemap-note');
    if (!el) return; // вкладка "Структура" ни разу не открывалась в этой сессии

    // Плиткой можно нарисовать только категорию с ИЗВЕСTНОЙ и положительной
    // суммой ЭТОГО периода: amount_eq "" — курса не нашлось (см.
    // reports_repo.hpp), amount_eq "0" — категория, которая была только в
    // периоде сравнения (см. StructureResult) — площадь для неё либо
    // неизвестна, либо буквально ноль, плитку не построить.
    var sized = categories.filter(function (c) {
      return c.amount_eq !== '' && parseFloat(c.amount_eq) > 0;
    });
    var skipped = categories.length - sized.length;
    noteEl.textContent = skipped > 0
      ? skipped + ' ' + pluralRu(skipped, ['категория', 'категории', 'категорий']) +
        ' без известной суммы за период не показан' + (skipped === 1 ? 'а' : 'ы') + ' на карте'
      : '';

    if (sized.length === 0) {
      el.innerHTML = '<p class="wallet-empty">Нет данных для карты за этот период.</p>';
      return;
    }

    // clientWidth 0 — контейнер сейчас невидим (см. комментарий у
    // lastStructureData) либо среда без реального layout-движка (jsdom-тест,
    // см. README wallet-web); 600 — тот же порядок ширины, что и вся эта
    // SPA (.card.wide — 900px, минус паддинги/сайдбар).
    var containerW = el.clientWidth || 600;
    el._treemapW = el.clientWidth;
    observeTreemapWidth(el);
    var containerH = treemapHeight(el, containerW);
    el.style.height = containerH + 'px';
    var rects = squarifyTreemap(
      sized.map(function (c) { return parseFloat(c.amount_eq); }),
      containerW,
      containerH
    );

    el.innerHTML = rects
      .map(function (r) {
        var c = sized[r.index];
        var bg = treemapTileColor(r.index);
        var fg = isDarkColor(bg) ? 'var(--surf)' : 'var(--ink)';
        // Мелкие плитки не тянут все три строки текста — режем снизу вверх
        // (сначала пропадает доля, потом сумма), а не мельчим шрифт до
        // нечитаемого: то же решение, что и у самого дизайна (t.fs).
        var showPct = r.h >= 50 && c.pct !== null && c.pct !== undefined;
        var showSum = r.h >= 34;
        var fs = r.w < 70 || r.h < 40 ? 11 : r.w > 160 && r.h > 90 ? 16 : 13;
        return (
          '<div class="treemap-tile" title="' + escapeHtml(structureAreaHintTitle(c)) + '" style="' +
          'left:' + r.x + 'px;top:' + r.y + 'px;width:' + Math.max(0, r.w) + 'px;height:' +
          Math.max(0, r.h) + 'px;background:' + bg + ';color:' + fg + ';font-size:' + fs + 'px">' +
          '<div class="treemap-tile-name">' + escapeHtml(c.account_name) + '</div>' +
          (showSum ? '<div class="treemap-tile-sum">' + fmtEq(c.amount_eq) + '</div>' : '') +
          (showPct ? '<div class="treemap-tile-pct">' + escapeHtml(c.pct) + '%</div>' : '') +
          '</div>'
        );
      })
      .join('');
  }

  // Вызывается и сразу после загрузки данных, и при переключении на вкладку
  // "Структура" (см. switchReportsView) — какое из двух событий наступит
  // вторым, тем и будет построена итоговая карта (см. lastStructureData).
  function renderTreemapIfVisible() {
    if (lastStructureData) renderTreemap(lastStructureData.categories);
  }

  // Иконка категории (Design/.../Отчёты - веб.dc.html: круг на подложке
  // `--sand2` с картинкой по центру, background-image, а не <img>) — та же
  // разметка, что и в макете, только источник картинки настоящий:
  // GET /sync/blobs/:sha256 (blob.cpp) — сессионной куки достаточно,
  // device_id не нужен (см. reports_repo.hpp). background-image, а не <img>,
  // ещё и потому, что деградирует бесшумно: не найдётся/не декодируется —
  // виден просто пустой кружок подложки, а не сломанная иконка браузера.
  // extraClass — "Список операций" (opsRowIconHtml) добавляет свой размер
  // поверх базового .cat-icon, не дублируя разметку с картинкой.
  function categoryIconHtml(sha256, extraClass) {
    if (!sha256) return ''; // "" — SQL NULL (transfer у f_operations_for_period, см. её .sql) или, в остальных отчётах, сюда попасть не должны (account.icon_uuid NOT NULL) — не падать же, если вдруг
    return '<span class="cat-icon' + (extraClass ? ' ' + extraClass : '') +
      '" style="background-image:url(\'/sync/blobs/' + sha256 + '\')"></span>';
  }

  // --- Единый выбор «пилюля» (pill-picker) -----------------------------------
  // По прямому запросу (2026-12-12): выбор из списка — всегда такая пилюля, а не
  // нативный <select>. У категории и кошелька в строке стоит их иконка, список
  // раскрывается под пилюлей, стрелка — свой SVG (нативная стрелка <select>
  // стояла криво и ни выровнять, ни перекрасить её нельзя). Новые выборы
  // делать только через pillPickerHtml / pillSelectHtml.
  //
  // Значение живёт в скрытом <input id="<id>">: код вокруг читает `.value` и
  // слушает `change` ровно так же, как у <select>; выбор строки шлёт на этот
  // input всплывающий `change`. Кнопка — #<id>-btn. Обработчики — один набор
  // на document (wirePillPickers), перерисовка разметки их не плодит.
  // Программно: pillPickerSetValue (вместо `select.value = …`),
  // pillPickerSetOptions (вместо `select.innerHTML = …`), pillPickerText
  // (вместо `options[selectedIndex].text`).
  //
  // items: [{value, label, sub?, icon?, group?}] — icon это icon_sha256; sub —
  // приглушённая подпись (код валюты кошелька); group — заголовок группы перед
  // этой строкой. pillSelectHtml — то же из готовых <option>/<optgroup>
  // (data-icon, data-sub у <option>): прежняя разметка опций остаётся как была.
  // Список раскрывается position:fixed — его не обрезают ни таблица выписок,
  // ни <dialog>; при нехватке места снизу открывается вверх.
  var PILL_ARROW_SVG =
    '<svg class="pill-picker-arrow" viewBox="0 0 10 6" width="10" height="6" aria-hidden="true">' +
    '<path d="M1 1l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.5" ' +
    'stroke-linecap="round" stroke-linejoin="round"/></svg>';

  function pillContentHtml(it, withGap) {
    return (it.icon ? categoryIconHtml(it.icon, 'pill-picker-icon')
      : (withGap ? '<span class="pill-picker-icon-gap"></span>' : '')) +
      '<span class="pill-picker-text">' + escapeHtml(it.label) + '</span>' +
      (it.sub ? '<span class="pill-picker-sub">' + escapeHtml(it.sub) + '</span>' : '');
  }

  function pillRowsHtml(items, cur) {
    var anyIcon = items.some(function (it) { return !!it.icon; });
    return items.map(function (it) {
      var on = it === cur;
      return (it.group ? '<div class="pill-picker-group">' + escapeHtml(it.group) + '</div>' : '') +
        '<div class="pill-picker-row' + (on ? ' active' : '') + '" role="option" tabindex="-1" data-value="' +
        escapeHtml(it.value) + '"' + (it.placeholder ? ' data-placeholder="1"' : '') +
        ' aria-selected="' + (on ? 'true' : 'false') + '"><span class="pill-picker-content">' +
        pillContentHtml(it, anyIcon) + '</span></div>';
    }).join('');
  }

  function pillDisplayHtml(cur, placeholder) {
    return cur && !cur.placeholder ? pillContentHtml(cur, false)
      : '<span class="pill-picker-text">' + escapeHtml(cur ? cur.label : (placeholder || '')) + '</span>';
  }

  // opts: placeholder (когда значения нет среди items), disabled, compact
  // (строка таблицы), invalid, ariaLabel, attrs (готовая строка атрибутов
  // для скрытого input — data-f и т. п.).
  function pillPickerHtml(id, items, selected, opts) {
    opts = opts || {};
    var cur = null;
    items.forEach(function (it) { if (it.value === selected) cur = it; });
    var empty = !cur || cur.placeholder;
    return '<div class="pill-picker' + (opts.compact ? ' compact' : '') + (opts.invalid ? ' invalid' : '') +
      '" id="' + id + '-picker">' +
      '<button type="button" class="pill-picker-btn" id="' + id + '-btn" aria-haspopup="listbox" aria-expanded="false"' +
      (opts.ariaLabel ? ' aria-label="' + escapeHtml(opts.ariaLabel) + '"' : '') + (opts.disabled ? ' disabled' : '') + '>' +
      '<span class="pill-picker-display' + (empty ? ' pill-picker-placeholder' : '') + '">' +
      pillDisplayHtml(cur, opts.placeholder) + '</span>' + PILL_ARROW_SVG + '</button>' +
      '<input type="hidden" id="' + id + '" value="' + escapeHtml(cur ? cur.value : '') + '"' + (opts.attrs || '') + '>' +
      '<div class="pill-picker-list" hidden>' +
      '<div class="pill-picker-search"><input type="text" class="pill-picker-q" placeholder="Поиск…" ' +
      'autocomplete="off" spellcheck="false" aria-label="Поиск по списку"></div>' +
      '<div class="pill-picker-rows" role="listbox">' + pillRowsHtml(items, cur) + '</div>' +
      '<div class="pill-picker-none" hidden>Ничего не найдено</div></div></div>';
  }

  // Готовые <option>/<optgroup> → items и выбранное значение (как у <select>:
  // нет selected — первая опция).
  function pillItemsFromOptions(optionsHtml) {
    var tmp = document.createElement('select');
    tmp.innerHTML = optionsHtml;
    var items = [];
    function add(o, group) {
      items.push({
        value: o.value, label: o.textContent, group: group || '', placeholder: o.value === '',
        icon: o.getAttribute('data-icon') || '', sub: o.getAttribute('data-sub') || '',
      });
    }
    Array.prototype.forEach.call(tmp.children, function (n) {
      if (n.tagName === 'OPTGROUP') {
        Array.prototype.forEach.call(n.children, function (o, i) { add(o, i === 0 ? n.label : ''); });
      } else add(n, '');
    });
    return { items: items, selected: items.length ? tmp.value : '' };
  }

  function pillSelectHtml(id, optionsHtml, opts) {
    var p = pillItemsFromOptions(optionsHtml);
    return pillPickerHtml(id, p.items, p.selected, opts);
  }

  function pillPickerOf(id) {
    var input = document.getElementById(id);
    return input ? input.closest('.pill-picker') : null;
  }

  function pillPickerApplyRow(picker, row) {
    var input = picker.querySelector('input[type="hidden"]');
    Array.prototype.forEach.call(picker.querySelectorAll('.pill-picker-row'), function (r) {
      var on = r === row;
      r.classList.toggle('active', on);
      r.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    var content = row.querySelector('.pill-picker-content').cloneNode(true);
    var gap = content.querySelector('.pill-picker-icon-gap');
    if (gap) gap.parentNode.removeChild(gap);
    var disp = picker.querySelector('.pill-picker-display');
    disp.classList.toggle('pill-picker-placeholder', row.hasAttribute('data-placeholder'));
    disp.innerHTML = content.innerHTML;
    input.value = row.getAttribute('data-value');
  }

  // Программная установка значения (восстановление состояния, «Назад»):
  // `change` не шлёт — как и у <select>.
  function pillPickerSetValue(id, value) {
    var picker = pillPickerOf(id);
    if (!picker) return;
    var rows = picker.querySelectorAll('.pill-picker-row');
    for (var i = 0; i < rows.length; i++) {
      if (rows[i].getAttribute('data-value') === value) { pillPickerApplyRow(picker, rows[i]); return; }
    }
  }

  // Замена списка опций на месте — скрытый input остаётся тем же узлом, поэтому
  // слушатели на него (addEventListener('change')) не теряются.
  function pillPickerSetOptions(id, optionsHtml) {
    var p = pillItemsFromOptions(optionsHtml);
    pillPickerSetItems(id, p.items, p.selected, '');
  }

  // То же, но из готовых items (справочники, где данные уже объекты, а не <option>).
  function pillPickerSetItems(id, items, selected, placeholder) {
    var picker = pillPickerOf(id);
    if (!picker) return;
    var cur = null;
    items.forEach(function (it) { if (it.value === selected) cur = it; });
    picker.querySelector('.pill-picker-rows').innerHTML = pillRowsHtml(items, cur);
    pillPickerFilter(picker, '');
    var disp = picker.querySelector('.pill-picker-display');
    disp.classList.toggle('pill-picker-placeholder', !cur || !!cur.placeholder);
    disp.innerHTML = pillDisplayHtml(cur, placeholder || '');
    picker.querySelector('input[type="hidden"]').value = cur ? cur.value : '';
  }

  // Справочник валют → items пилюли: код — подпись, название — вторая строка
  // (поиск идёт по обоим), флаг — иконка. key — какое поле валюты станет значением.
  function currencyPillItems(list, key) {
    return list.map(function (c) {
      return { value: c[key || 'iso_code'], label: c.iso_code, sub: c.name, icon: c.icon_sha256 || '' };
    });
  }

  // Валюта эквивалента ("Отчёты", "Настройки"): пока справочник не пришёл —
  // единственная строка с текущим кодом, чтобы кнопка не была пустой.
  function eqCurrencyPillItems(current) {
    var items = currencyPillItems(eqPickerCurrencies(current));
    return items.length ? items : [{ value: current, label: current }];
  }

  // Подпись выбранной строки (вместо options[selectedIndex].text).
  function pillPickerText(id) {
    var picker = pillPickerOf(id);
    var el = picker && picker.querySelector('.pill-picker-row.active .pill-picker-text');
    return el ? el.textContent : '';
  }

  function pillPickerPlace(picker) {
    var list = picker.querySelector('.pill-picker-list');
    var rect = picker.querySelector('.pill-picker-btn').getBoundingClientRect();
    var below = window.innerHeight - rect.bottom - 12;
    var up = below < 220 && rect.top > below;
    list.style.minWidth = rect.width + 'px';
    // Высота строк = доступное место минус поле поиска и отступы.
    picker.querySelector('.pill-picker-rows').style.maxHeight =
      (Math.max(160, Math.min(320, (up ? rect.top : below) - 6)) - 56) + 'px';
    list.style.left = '0px';
    list.style.top = '0px';
    list.style.bottom = '';
    var w = list.offsetWidth;
    var h = list.offsetHeight;
    var wantLeft = Math.max(8, Math.min(rect.left, window.innerWidth - 8 - w));
    var wantTop = up ? rect.top - 6 - h : rect.bottom + 6;
    // У предка с transform/filter «fixed» отсчитывается не от окна: измеряем, где
    // список оказался при 0/0, и вычитаем это смещение.
    var at = list.getBoundingClientRect();
    list.style.left = (wantLeft - at.left) + 'px';
    list.style.top = (wantTop - at.top) + 'px';
  }

  // Показать строку, прокручивая только сам список: scrollIntoView крутил бы ещё
  // и страницу, а прокрутка страницы закрывает список (см. wirePillPickers).
  function pillRowReveal(row) {
    var list = row.closest('.pill-picker-rows');
    if (row.offsetTop < list.scrollTop) list.scrollTop = row.offsetTop - 6;
    else if (row.offsetTop + row.offsetHeight > list.scrollTop + list.clientHeight) {
      list.scrollTop = row.offsetTop + row.offsetHeight - list.clientHeight + 6;
    }
  }

  function pillNorm(str) {
    return String(str).toLowerCase().replace(/ё/g, 'е');
  }

  function pillVisibleRows(picker) {
    return Array.prototype.filter.call(picker.querySelectorAll('.pill-picker-row'), function (r) { return !r.hidden; });
  }

  // «Курсор» списка (клавиатура): подсвеченная строка, Enter выбирает её.
  function pillPickerHl(picker, row) {
    Array.prototype.forEach.call(picker.querySelectorAll('.pill-picker-row.hl'), function (r) { r.classList.remove('hl'); });
    if (row) { row.classList.add('hl'); pillRowReveal(row); }
  }

  // Фильтр по введённым буквам: подстрока без учёта регистра и ё/е — по названию
  // и по подписи (код валюты). Заголовки групп без подходящих строк прячутся.
  function pillPickerFilter(picker, query) {
    var q = pillNorm(query.trim());
    var group = null;
    var groupShown = false;
    var any = false;
    Array.prototype.forEach.call(picker.querySelector('.pill-picker-rows').children, function (n) {
      if (n.classList.contains('pill-picker-group')) {
        if (group) group.hidden = !groupShown;
        group = n;
        groupShown = false;
        return;
      }
      var show = !q || pillNorm(n.textContent).indexOf(q) >= 0;
      n.hidden = !show;
      if (show) { groupShown = true; any = true; }
    });
    if (group) group.hidden = !groupShown;
    picker.querySelector('.pill-picker-none').hidden = any;
    var first = pillVisibleRows(picker)[0] || null;
    pillPickerHl(picker, q ? first : (picker.querySelector('.pill-picker-row.active') || null));
  }

  function pillPickerSetOpen(picker, open) {
    var list = picker.querySelector('.pill-picker-list');
    var btn = picker.querySelector('.pill-picker-btn');
    var q = picker.querySelector('.pill-picker-q');
    list.hidden = !open;
    picker.classList.toggle('open', open);
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open) {
      q.value = '';
      pillPickerFilter(picker, '');
      pillPickerPlace(picker);
      var active = picker.querySelector('.pill-picker-row.active');
      if (active) pillRowReveal(active);
      // На телефоне фокус в поле поднял бы клавиатуру поверх списка — там поиск по касанию.
      if (!(window.matchMedia && window.matchMedia('(pointer: coarse)').matches)) q.focus({ preventScroll: true });
    }
  }

  function pillPickerCloseAll(except) {
    var open = document.querySelectorAll('.pill-picker.open');
    for (var i = 0; i < open.length; i++) if (open[i] !== except) pillPickerSetOpen(open[i], false);
  }

  function pillPickerSelect(row) {
    var picker = row.closest('.pill-picker');
    var input = picker.querySelector('input[type="hidden"]');
    var changed = input.value !== row.getAttribute('data-value');
    pillPickerApplyRow(picker, row);
    pillPickerSetOpen(picker, false);
    picker.querySelector('.pill-picker-btn').focus({ preventScroll: true });
    if (changed) input.dispatchEvent(new Event('change', { bubbles: true }));
  }

  var pillPickersWired = false;

  function wirePillPickers() {
    if (pillPickersWired) return;
    pillPickersWired = true;
    document.addEventListener('click', function (ev) {
      var t = ev.target;
      if (!t || !t.closest) return;
      var row = t.closest('.pill-picker-row');
      if (row) { ev.preventDefault(); pillPickerSelect(row); return; }
      var btn = t.closest('.pill-picker-btn');
      if (btn) {
        ev.preventDefault(); // кнопка внутри <label> иначе «кликнула» бы второй раз
        var picker = btn.closest('.pill-picker');
        var open = !picker.classList.contains('open');
        pillPickerCloseAll(picker);
        pillPickerSetOpen(picker, open);
        return;
      }
      if (!t.closest('.pill-picker')) pillPickerCloseAll(null);
    });
    // Список fixed — при прокрутке страницы/окна он остался бы висеть: закрываем
    // (прокрутка самого списка не в счёт).
    window.addEventListener('scroll', function (ev) {
      if (ev.target && ev.target.closest && ev.target.closest('.pill-picker-list')) return;
      pillPickerCloseAll(null);
    }, true);
    window.addEventListener('resize', function () { pillPickerCloseAll(null); });
    // Поле поиска внутри списка: фильтр по буквам. Ввод и change поля гасим здесь же,
    // в capture, — иначе их примут за правку поля формы (обработчики на корне экранов).
    document.addEventListener('input', function (ev) {
      var t = ev.target;
      if (!t.classList || !t.classList.contains('pill-picker-q')) return;
      ev.stopPropagation();
      pillPickerFilter(t.closest('.pill-picker'), t.value);
    }, true);
    document.addEventListener('change', function (ev) {
      if (ev.target.classList && ev.target.classList.contains('pill-picker-q')) ev.stopPropagation();
    }, true);
    document.addEventListener('keydown', function (ev) {
      var t = ev.target;
      var picker = t && t.closest ? t.closest('.pill-picker') : null;
      if (!picker) return;
      var open = picker.classList.contains('open');
      var isBtn = t.classList.contains('pill-picker-btn');
      if (ev.key === 'Escape' && open) {
        // Escape в <dialog> закрыл бы всю форму — гасим, закрывается только список.
        ev.preventDefault();
        ev.stopPropagation();
        pillPickerSetOpen(picker, false);
        picker.querySelector('.pill-picker-btn').focus({ preventScroll: true });
      } else if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
        ev.preventDefault();
        ev.stopPropagation();
        if (!open) { pillPickerCloseAll(picker); pillPickerSetOpen(picker, true); return; }
        var rows = pillVisibleRows(picker);
        if (!rows.length) return;
        var at = rows.indexOf(picker.querySelector('.pill-picker-row.hl'));
        var next = ev.key === 'ArrowDown' ? Math.min(rows.length - 1, at + 1) : Math.max(0, at < 0 ? 0 : at - 1);
        pillPickerHl(picker, rows[next]);
      } else if (ev.key === 'Enter' && open) {
        // Enter в поле поиска не должен отправлять форму («Записать» в диалоге).
        ev.preventDefault();
        ev.stopPropagation();
        var hl = picker.querySelector('.pill-picker-row.hl');
        if (hl && !hl.hidden) pillPickerSelect(hl);
      } else if (ev.key === 'Tab' && open) {
        pillPickerSetOpen(picker, false);
      } else if (isBtn && !open && ev.key.length === 1 && ev.key !== ' ' && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
        // Печать на пилюле открывает список и сразу идёт в поиск (фокус переезжает
        // в поле до того, как символ вставится).
        pillPickerCloseAll(picker);
        pillPickerSetOpen(picker, true);
      }
    }, true);
  }

  function renderStructureResult(data) {
    var el = document.getElementById('structure-result');
    if (data.categories.length === 0) {
      el.innerHTML = '<p class="wallet-empty">Нет расходов за этот период.</p>';
      return;
    }
    var showCmp = data.compared;
    var head =
      '<tr><th>Категория</th><th>Сумма (экв.)</th><th>Доля</th>' +
      (showCmp ? '<th>Было</th><th>Сдвиг</th>' : '') +
      '</tr>';
    var rows = data.categories
      .map(function (row) {
        var barWidth = row.pct === null || row.pct === undefined ? 0 : row.pct;
        var nameCell =
          '<div class="cat-name-row">' + categoryIconHtml(row.icon_sha256) +
          '<div class="cat-name-col">' +
          '<div>' + escapeHtml(row.account_name) + '</div>' +
          '<div class="reports-bar"><div class="reports-bar-fill" style="width:' +
          escapeHtml(String(barWidth)) + '%"></div></div>' +
          '</div>' +
          (row.account_uuid ? '<button type="button" class="link-btn struct-pace" data-pace-cat="' + escapeHtml(row.account_uuid) +
            '" title="Темп месяца по этой категории">Темп →</button>' : '') +
          '</div>';
        var cmpCells = showCmp
          ? '<td>' + pctText(row.pct_before) + '</td><td>' + ppDeltaHtml(row.pp_delta) + '</td>'
          : '';
        return (
          '<tr><td>' + nameCell + '</td>' +
          '<td>' + formatStructureAmount(row.amount_eq) + '</td>' +
          '<td>' + pctText(row.pct) + '</td>' +
          cmpCells + '</tr>'
        );
      })
      .join('');
    var totalColspan = showCmp ? 4 : 2;
    el.innerHTML =
      '<table class="reports-table"><thead>' + head + '</thead>' +
      '<tbody>' + rows + '</tbody>' +
      '<tfoot><tr><td>Итого</td><td>' + reportTotalHtml(data) + '</td>' +
      '<td colspan="' + (totalColspan - 1) + '"></td></tr></tfoot></table>';
  }

  function refreshStructure() {
    var el = document.getElementById('structure-result');
    el.innerHTML = '<p class="sub">Загрузка…</p>';

    var fromStr = document.getElementById('period-from').value;
    var toStr = document.getElementById('period-to').value;
    var params = {
      from: fromStr + 'T00:00:00',
      to: toStr + 'T23:59:59',
      eq_currency: eqCurrencyValue(),
    };

    var cmpMode = document.getElementById('structure-cmp-mode').value;
    var cmpRange = computeCmpRange(cmpMode, fromStr, toStr);
    if (cmpRange) {
      params.cmp_from = isoDate(cmpRange.from) + 'T00:00:00';
      params.cmp_to = isoDate(cmpRange.to) + 'T23:59:59';
    }

    fetchReport('expense-structure', params)
      .then(function (data) {
        if (!data) return;
        lastStructureData = data;
        renderStructureResult(data);
        renderTreemapIfVisible();
        renderOverviewMiniStructure();
      })
      .catch(function (err) {
        el.innerHTML = reportsErrorHtml('Не удалось загрузить структуру расходов: ' + err.message);
      });
  }

  // "Категории во времени" (Design/.../Отчёты - веб.dc.html, экран "cats") —
  // по прямому запросу, карточки по умолчанию — топ-12 ПО РАЗМЕРУ (основные
  // затраты), не по изменению, как в дизайне: там ровно 12 категорий
  // выдуманы заранее, и "показать все" случайно совпадает с любой
  // сортировкой; в реальной схеме категорий может быть сколько угодно,
  // поэтому какие именно 12 попадут на экран по умолчанию — решает сумма за
  // выбранный период, а не дельта. Сам catsAll при этом держит ВСЕ категории
  // целиком (2026-09-11, по прямому запросу — "выбрать любую категорию, не
  // только первые 12, поиском"): поиск (#cats-search) ищет по catsAll, топ-12
  // — лишь вид по умолчанию, см. catsVisibleList.
  //
  // Окно/группировка — генерализованы 2026-09-11 (по прямому запросу, тот же
  // принцип, что и у "Динамики", см. её раздел выше): раньше это было
  // ФИКСИРОВАННОЕ окно в 24 месяца [12 сравнения + 12 текущих], независимо
  // от period-from/-to — теперь окно = сам выбранный период плюс период
  // сравнения ТОЙ ЖЕ длины ДО него (reportsWindowWithComparison), разбитый
  // на бакеты выбранной группировки (#period-group, groupByValue).
  //
  // НИ ОДНОЙ новой SQL-функции — тот же приём, что и "Динамика": переиспользуем
  // GET /api/reports/operations (плоский список операций,
  // reports_repo.hpp::operations_for_period) и группируем по (категория,
  // бакет) уже здесь, на клиенте — сервис такую группировку в SQL сознательно
  // не делает нигде (см. README wallet-api/schema/function про операции:
  // "поиск/фильтр/группировка — уже на стороне сервиса, не в SQL").
  //
  // Урезано относительно дизайна: там ещё есть линия "доля категории в
  // расходах месяца" (catShare) — потребовала бы отдельного похода за суммой
  // расхода КАЖДОГО бакета целиком (income-expense-by-month), только ради
  // одной вспомогательной линии; опущена, как и "среднее за 3" на "Динамике"
  // (см. её комментарий выше про тот же принцип урезания).

  var catsBuckets = [];   // bucket_start окна [prevFrom..curTo], от старого к новому — индекс в monthly[] у каждой категории, см. refreshCategories
  var catsSplitIndex = 0; // индекс первого "текущего" (не приглушённого) бакета — см. bucketSplitIndex
  var catsAll = [];       // ВСЕ категории (не только топ-12) {uuid, name, icon, monthly:[N чисел], cur, prev}, desc по cur
  var catsSelected = null; // uuid текущей выбранной в графике категории
  var catsIncomplete = false;
  var catsQuery = '';      // поиск по названию (#cats-search) — см. catsVisibleList

  // Разбор operations_for_period в catsAll — как opsTopCategoriesHtml выше,
  // курс не нашёлся (amount_eq "" -> NaN) тихо пропускает ЭТУ строку, а не
  // считает её нулём (тот же приём, что и в "Списке операций"); operations
  // вне запрошенного окна теоретически невозможны (сервис сам режет по
  // from/to), но пропущенный индекс на всякий случай просто пропускает такую
  // строку, а не роняет всю агрегацию.
  function buildCatsFromOperations(rows, transferSet) {
    var groupBy = groupByValue();
    var idxByStart = {};
    catsBuckets.forEach(function (b, i) { idxByStart[b] = i; });
    var byUuid = {};
    rows.forEach(function (r) {
      if (!r.category_uuid) return;
      // Transfer — как в «Структуре расходов»: расход (нога кошелёк → Transfer)
      // минус приход (Transfer → кошелёк) = итог конвертации; приходные ноги
      // других категорий здесь не нужны.
      var isTransfer = !!(transferSet && transferSet[r.category_uuid]);
      if (r.kind !== 'expense' && !(isTransfer && r.kind === 'income')) return;
      var eq = parseFloat(r.amount_eq);
      if (isNaN(eq)) return;
      if (r.kind === 'income') eq = -eq;
      var idx = idxByStart[bucketStart(r.date.slice(0, 10), groupBy)];
      if (idx === undefined) return;
      var c = byUuid[r.category_uuid];
      if (!c) {
        c = byUuid[r.category_uuid] = {
          uuid: r.category_uuid, name: r.category_name, icon: r.icon_sha256,
          monthly: catsBuckets.map(function () { return 0; }),
        };
      }
      c.monthly[idx] += eq;
    });
    // Как в структуре: Transfer виден, только если за окно конвертация в минус.
    var list = Object.keys(byUuid).map(function (u) { return byUuid[u]; })
      .filter(function (c) {
        if (!(transferSet && transferSet[c.uuid])) return true;
        return c.monthly.reduce(function (a, b) { return a + b; }, 0) > 0.005;
      });
    list.forEach(function (c) {
      c.cur = c.monthly.slice(catsSplitIndex).reduce(function (a, b) { return a + b; }, 0);
      c.prev = c.monthly.slice(0, catsSplitIndex).reduce(function (a, b) { return a + b; }, 0);
    });
    list.sort(function (a, b) { return b.cur - a.cur; });
    catsAll = list; // ПОЛНЫЙ список — топ-12 теперь только вид по умолчанию карточек, см. catsVisibleList
  }

  // Что показать в сетке карточек — топ-12 по умолчанию (пустой поиск), либо
  // все категории, чьё название содержит запрос (по прямому запросу, поиск —
  // без ограничения в 12, иначе саму мысль "найти скрытую за топ-12
  // категорию" смысла нет). renderCatsChart ищет catsSelected в ПОЛНОМ
  // catsAll, а не в этом отфильтрованном виде — значит выбранная поиском
  // категория остаётся на графике выше, даже когда поиск потом очистили и
  // карточки вернулись к топ-12.
  function catsVisibleList() {
    var q = catsQuery.trim().toLowerCase();
    if (!q) return catsAll.slice(0, 12);
    return catsAll.filter(function (c) { return c.name.toLowerCase().indexOf(q) >= 0; });
  }

  function catsCardHtml(c) {
    var recent = c.monthly.slice(catsSplitIndex);
    var mx = Math.max.apply(null, recent) || 1;
    var bars = recent
      .map(function (v) { return '<div class="cats-card-bar" style="height:' + Math.max(2, Math.round((v / mx) * 100)) + '%"></div>'; })
      .join('');
    var chip = c.prev > 0 ? kpiChipHtml(String(c.cur), String(c.prev), 'down') : '';
    return (
      '<div class="cats-card' + (c.uuid === catsSelected ? ' active' : '') + '" data-cats-cat="' + c.uuid + '">' +
      '<div class="cats-card-head">' + categoryIconHtml(c.icon, 'cats-card-icon') +
      '<div class="cats-card-name">' + escapeHtml(c.name) + '</div></div>' +
      '<div class="cats-card-bars">' + bars + '</div>' +
      '<div class="cats-card-foot"><span class="cats-card-sum">' + fmtEq(c.cur.toFixed(2)) + '</span>' + chip + '</div>' +
      '</div>'
    );
  }

  function renderCatsCards() {
    var el = document.getElementById('cats-cards');
    if (!el) return;
    if (!catsAll.length) {
      el.innerHTML = '<p class="wallet-empty">Нет расходов за выбранный период.</p>';
      return;
    }
    var visible = catsVisibleList();
    el.innerHTML =
      (visible.length ? visible.map(catsCardHtml).join('') : '<p class="wallet-empty">Ничего не найдено.</p>') +
      (catsIncomplete ? '<div class="treemap-note">~ у части операций не нашёлся курс — суммы занижены</div>' : '');
  }

  // Верхняя панель — заголовок+4 статистики выбранной категории и график по
  // ВСЕМ бакетам окна (до catsSplitIndex — период сравнения, приглушены, см.
  // .chart-bar-before в style.css). Клик по карточке/строке поиска ниже (см.
  // wireCatsEvents) меняет catsSelected и зовёт эту функцию заново, без
  // похода в сеть — категория ищется в ПОЛНОМ catsAll (не только в топ-12
  // текущего вида карточек, см. catsVisibleList), значит сюда попадает и
  // категория, найденная поиском.
  function renderCatsChart() {
    var el = document.getElementById('cats-chart');
    if (!el) return;
    if (!catsAll.length) {
      el.innerHTML = '<p class="wallet-empty">Нет расходов за выбранный период.</p>';
      return;
    }
    var groupBy = groupByValue();
    var c = catsAll.filter(function (x) { return x.uuid === catsSelected; })[0] || catsAll[0];
    catsSelected = c.uuid;

    var maxVal = Math.max.apply(null, c.monthly) || 1;
    var bars = c.monthly.map(function (v, i) {
      var h = Math.round((v / maxVal) * 100);
      var label = bucketAxisLabel(catsBuckets[i], groupBy);
      // Без title — по прямому запросу ("хинт на графики всегда такой, как в
      // 'Расход по месяцам'"), см. wireCatsChartCrosshair ниже вместо
      // нативной всплывашки с задержкой браузера. data-cats-bucket — по
      // прямому запросу ("клик по колонке — переход в 'Список операций' с
      // фильтром по этому периоду и категории"), см. wireCatsEvents ниже,
      // тот же приём "детализации", что и .dyn-bar-col/goToMonthDetail.
      var beforeCls = i < catsSplitIndex ? ' chart-bar-before' : '';
      return (
        '<div class="month-bar-col cats-bar-col' + beforeCls + '" data-cats-bucket="' + catsBuckets[i] + '">' +
        '<div class="month-bars"><div class="month-bar expense" style="height:' + h + '%"></div></div>' +
        '<div class="month-label">' + label + '</div></div>'
      );
    }).join('');

    var curMonthly = c.monthly.slice(catsSplitIndex);
    var curCount = curMonthly.length;
    var avg = curCount ? c.cur / curCount : 0;
    var maxMonth = Math.max.apply(null, curMonthly) || 0;
    var deltaChip = c.prev > 0 ? kpiChipHtml(String(c.cur), String(c.prev), 'down') : '<span class="wallet-empty">—</span>';
    // Медиана расхода — по прямому запросу, тем же приёмом (renderMedianLines),
    // что на "Обзоре"/"Динамике", но всего ОДНА линия: тут нет второй серии
    // "доход", категория — это всегда расход. Считается по ТЕКУЩЕМУ периоду
    // (curMonthly, БЕЗ приглушённых бакетов сравнения) — та же область, что и
    // у соседнего "В среднем" чуть выше: одна и та же выборка, среднее и
    // медиана рядом должны отвечать на один вопрос ("сколько ТИПИЧНО тратится
    // в {groupBy} СЕЙЧАС"), а не сравнивать разные окна.
    var hasMedianLine = curCount >= 2;
    var catMedian = hasMedianLine ? median(curMonthly) : null;

    el.innerHTML =
      '<div class="cats-sel-head">' + categoryIconHtml(c.icon, 'cats-sel-icon') +
      '<div class="cats-sel-name">' + escapeHtml(c.name) + '</div>' +
      '<div class="dyn-sel-stats cats-sel-stats">' +
      dynStatHtml('За период', fmtEq(c.cur.toFixed(2))) +
      dynStatHtml('В среднем в ' + GROUP_UNIT[groupBy].acc, fmtEq(avg.toFixed(2))) +
      dynStatHtml('Максимум ' + GROUP_UNIT[groupBy].gen, fmtEq(maxMonth.toFixed(2))) +
      dynStatHtml('К предыдущему периоду', deltaChip) +
      '</div></div>' +
      '<div class="month-chart dyn-chart-wide">' + bars + '</div>' +
      '<div class="treemap-note">' +
      (catsSplitIndex > 0 ? 'Приглушённые столбцы — период сравнения, той же длины, что и выбранный. ' : '') +
      (hasMedianLine ? 'Пунктир — медиана расхода за текущий период. ' : '') +
      'Нажмите карточку категории ниже, чтобы сменить, или столбец — чтобы открыть операции этого периода.</div>';

    var chartEl = el.querySelector('.month-chart');
    thinAxisLabels(chartEl); // ДО оверлеев — см. renderOverviewMonthlyChart
    if (hasMedianLine) renderMedianLines(chartEl, '.cats-bar-col', [{ value: catMedian, cls: 'expense' }], maxVal);
    wireCatsChartCrosshair(chartEl, c.monthly, catsBuckets, groupBy, catMedian);
  }

  // Один делегированный обработчик на карточки — тем же приёмом, что
  // wireOpsEvents: карточки перестраиваются целиком при каждом клике
  // (подсветка active), навешивать слушатель на каждую заново не нужно.
  // Поле поиска (#cats-search) — статичная разметка вне #cats-cards (та же
  // причина, что и у #wallet-search/#cur-search: не перестраивается при
  // renderCatsCards, слушатель вешается один раз за весь заход на "Отчёты").
  function wireCatsEvents() {
    document.getElementById('view-cats').addEventListener('click', function (ev) {
      // Столбец графика — раньше карточки, чтобы клик по бару НЕ читался
      // заодно как клик по карточке (у обоих селекторов разные data-атрибуты,
      // пересечься им негде, но порядок проверки — тот же приём "сначала
      // самый специфичный обработчик", что и в wireOpsEvents).
      var barEl = ev.target.closest('[data-cats-bucket]');
      if (barEl) {
        var bStart = barEl.getAttribute('data-cats-bucket');
        goToOperationsForCategory(bStart, bucketEnd(bStart, groupByValue()), catsSelected);
        return;
      }
      var el = ev.target.closest('[data-cats-cat]');
      if (!el) return;
      catsSelected = el.getAttribute('data-cats-cat');
      renderCatsChart();
      renderCatsCards();
    });
    var searchEl = document.getElementById('cats-search');
    if (searchEl) {
      searchEl.addEventListener('input', function () {
        catsQuery = searchEl.value;
        renderCatsCards();
      });
    }
  }

  function refreshCategories() {
    var chartEl = document.getElementById('cats-chart');
    var cardsEl = document.getElementById('cats-cards');
    if (!chartEl) return; // вкладка 'cats' ещё не построена
    chartEl.innerHTML = '<p class="sub">Загрузка…</p>';
    cardsEl.innerHTML = '<p class="sub">Загрузка…</p>';
    // Новый период — прежний поиск к нему не привязан (тот же приём, что и
    // walletQuery у "Кошельков", см. refreshWalletBalances).
    catsQuery = '';
    var searchEl = document.getElementById('cats-search');
    if (searchEl) searchEl.value = '';

    // Окно — сам выбранный период плюс период сравнения ТОЙ ЖЕ длины ДО
    // него, разбитый на бакеты выбранной группировки — тот же приём, что и
    // у refreshDynamics() (см. её комментарий).
    var fromStr = document.getElementById('period-from').value;
    var toStr = document.getElementById('period-to').value;
    var groupBy = groupByValue();
    var win = reportsWindowWithComparison(fromStr, toStr);
    catsBuckets = buildBuckets(win.prevFrom, win.curTo, groupBy);
    catsSplitIndex = bucketSplitIndex(catsBuckets, win.curFrom);

    Promise.all([
      fetchAllOperations({
        from: win.prevFrom + 'T00:00:00', to: win.curTo + 'T23:59:59', eq_currency: eqCurrencyValue(),
      }),
      w1LoadTransferSet(),
    ])
      .then(function (res) {
        var data = res[0];
        if (!data || !res[1]) return;
        catsIncomplete = data.incomplete;
        buildCatsFromOperations(data.operations, res[1]);
        // Автовыбор — самая крупная категория; при переключении карточкой/
        // поиском (см. wireCatsEvents) выбор остаётся, пока категория ещё
        // встречается в данных нового периода, иначе сбрасывается на самую
        // крупную.
        var stillTop = catsAll.filter(function (c) { return c.uuid === catsSelected; }).length > 0;
        if (!stillTop) {
          catsSelected = catsAll.length ? catsAll[0].uuid : null;
        }
        renderCatsCards();
        renderCatsChart();
      })
      .catch(function (err) {
        chartEl.innerHTML = reportsErrorHtml('Не удалось загрузить категории во времени: ' + err.message);
      });
  }

  // ======================================================================
  // Новые отчёты, волна 1 (change reports-flow-and-rhythm): «Поток денег»
  // (flow), «Крупнейшие траты» (top), «Календарь трат» (cal), «Темп месяца»
  // (pace). Серверных правок нет: flow читает /income + /expense-structure
  // (сервер сам гасит ноги переводов и переоценку), остальные три — плоский
  // /operations, как «Динамика»/«Категории во времени».
  // ======================================================================

  var W1_TRANSFER_SYSTEM_KIND = 1; // accounts.system_kind категории Transfer (ноги кросс-валютного перевода)
  var w1Tokens = { flow: 0, top: 0, cal: 0, pace: 0 }; // отбрасывает ответ, пришедший после более нового refresh*
  var topLimit = 20; // «Показать» у «Крупнейших трат» — переживает перезагрузку, пока открыты «Отчёты» (renderReports не сбрасывает)

  function w1Utc(s) {
    var p = s.split('-');
    return Date.UTC(parseInt(p[0], 10), parseInt(p[1], 10) - 1, parseInt(p[2], 10));
  }

  // Работа с датами — строками YYYY-MM-DD и UTC-арифметикой: день операции
  // читается из date.slice(0, 10) без часового пояса (как bucketStart), а
  // локальный Date тут сдвигал бы дни около перевода часов.
  function w1AddDays(s, n) {
    var d = new Date(w1Utc(s) + n * 86400000);
    return d.getUTCFullYear() + '-' + pad2(d.getUTCMonth() + 1) + '-' + pad2(d.getUTCDate());
  }

  function w1DaysBetween(a, b) { return Math.round((w1Utc(b) - w1Utc(a)) / 86400000); }

  function w1Dow(s) { return (new Date(w1Utc(s)).getUTCDay() + 6) % 7; } // 0 — понедельник

  function w1Today() { return isoDate(new Date()); }

  function w1DateRu(s) { return s.slice(8, 10) + '.' + s.slice(5, 7) + '.' + s.slice(0, 4); }

  function w1DateLong(s) {
    return parseInt(s.slice(8, 10), 10) + ' ' + RU_MONTH_GEN[parseInt(s.slice(5, 7), 10) - 1] + ' ' + s.slice(0, 4);
  }

  // Суммы новых отчётов — целыми (как в спеках: «12 000 ₽»), копейки только у
  // мелких (< 100) значений, где округление исказило бы сумму.
  function w1NumStr(n) { return Math.abs(n) < 100 ? n.toFixed(2) : String(Math.round(n)); }

  function w1Money(n) { return fmtEq(w1NumStr(n)); }

  // То же простым текстом — для data-hint (подсказка рисуется через textContent).
  function w1MoneyPlain(n) { return groupThousands(w1NumStr(n)) + ' ' + eqCurrencySymbol(); }

  function w1Truncate(s, max) { return s.length > max ? s.slice(0, max - 1) + '…' : s; }

  function w1Pct(part, total) { return total > 0 ? Math.round((part / total) * 100) : 0; }

  function w1Period() {
    return {
      from: document.getElementById('period-from').value,
      to: document.getElementById('period-to').value,
      eq: eqCurrencyValue(),
    };
  }

  function w1SetBody(id, html) {
    var el = document.getElementById(id);
    if (el) el.innerHTML = html;
  }

  // Пороговое значение по ближайшему рангу (p ∈ (0, 1]) в уже отсортированном по возрастанию массиве.
  function w1Quantile(sortedAsc, p) {
    if (!sortedAsc.length) return 0;
    return sortedAsc[Math.max(0, Math.ceil(p * sortedAsc.length) - 1)];
  }

  // Подсказка под курсором — один плавающий узел на все новые разделы; текст
  // лежит в data-hint (обычный текст, строки через \n), узел рисует его
  // textContent-ом с white-space: pre-line, поэтому экранировать нечего.
  function w1Hint() {
    var el = document.getElementById('w1-hint');
    if (!el) {
      el = document.createElement('div');
      el.id = 'w1-hint';
      el.className = 'w1-hint';
      el.hidden = true;
      document.body.appendChild(el);
    }
    return el;
  }

  // html — необязательная готовая разметка (уже экранированная): подсказка «Темпа
  // месяца» строится как на «Обзоре» — заголовок и строки со значками линий.
  var w1HideTimer = null;
  // Гасим с короткой задержкой: курсор, переходящий между соседними узлами,
  // на миг оказывается «в пустоте» — без задержки подсказка мигала.
  function w1HideHintSoon() {
    if (w1HideTimer) return;
    w1HideTimer = setTimeout(function () { w1HideTimer = null; w1HideHint(); }, 120);
  }

  function w1ShowHint(text, ev, html) {
    if (w1HideTimer) { clearTimeout(w1HideTimer); w1HideTimer = null; }
    var el = w1Hint();
    // Тот же текст не переписываем на каждом mousemove: пересборка узла даёт перерисовку и мерцание.
    var key = html ? 'h:' + html : 't:' + text;
    if (el.getAttribute('data-key') !== key) {
      if (html) el.innerHTML = html; else el.textContent = text;
      el.setAttribute('data-key', key);
    }
    if (el.hidden) el.hidden = false;
    var x = ev.clientX + 14;
    var y = ev.clientY + 14;
    var w = el.offsetWidth;
    var h = el.offsetHeight;
    if (x + w > window.innerWidth - 8) x = Math.max(8, ev.clientX - w - 14);
    if (y + h > window.innerHeight - 8) y = Math.max(8, ev.clientY - h - 14);
    el.style.left = x + 'px';
    el.style.top = y + 'px';
  }

  function w1HideHint() {
    if (w1HideTimer) { clearTimeout(w1HideTimer); w1HideTimer = null; }
    var el = document.getElementById('w1-hint');
    if (el && !el.hidden) el.hidden = true;
  }

  // Множество uuid категорий Transfer (system_kind = 1) из GET /api/reports/accounts
  // (тот же кэшируемый запрос, что у ИИ-формы и бота). Ошибка запроса НЕ
  // глотается: раздел покажет свою ошибку загрузки, а не посчитает с ногами
  // перевода (спека: «Что считается тратой»).
  function w1LoadTransferSet() {
    return fetchReport('accounts', {}).then(function (data) {
      if (!data) return null;
      var set = {};
      (data.accounts || []).forEach(function (a) {
        if (a.kind === 'category' && a.system_kind === W1_TRANSFER_SYSTEM_KIND) set[a.uuid] = true;
      });
      return set;
    });
  }

  // Операции расхода без ног перевода: kind = 'expense', категория не из
  // transferSet. Строки без курса (amount_eq пуст/NaN) не считаются нулём, а
  // идут в missing — под отчётом сноска. day — YYYY-MM-DD операции.
  function w1ExpenseItems(rows, transferSet) {
    var items = [];
    var missing = 0;
    rows.forEach(function (r) {
      if (r.kind !== 'expense') return;
      if (r.category_uuid && transferSet[r.category_uuid]) return;
      var eq = parseFloat(r.amount_eq);
      if (isNaN(eq)) { missing++; return; }
      items.push({ day: r.date.slice(0, 10), eq: eq, row: r });
    });
    return { items: items, missing: missing };
  }

  // Окно операций «Календаря»/«Крупнейших»: то же, что у «Динамики» и
  // «Категорий во времени» (период + предыдущий период той же длины) — запрос
  // уже идёт ради соседних экранов, склеивается через reportsInFlight, а нужный
  // период отрезается в браузере.
  function w1LoadPeriodExpenses(period) {
    var win = reportsWindowWithComparison(period.from, period.to);
    return Promise.all([
      fetchAllOperations({
        from: win.prevFrom + 'T00:00:00', to: win.curTo + 'T23:59:59', eq_currency: period.eq,
      }),
      w1LoadTransferSet(),
    ]).then(function (res) {
      if (!res[0] || !res[1]) return null; // 401 — renderLogin() уже вызван
      var all = w1ExpenseItems(res[0].operations, res[1]);
      var items = all.items.filter(function (it) { return it.day >= period.from && it.day <= period.to; });
      var missing = 0;
      res[0].operations.forEach(function (r) {
        var d = r.date.slice(0, 10);
        if (r.kind === 'expense' && d >= period.from && d <= period.to &&
            !(r.category_uuid && res[1][r.category_uuid]) && isNaN(parseFloat(r.amount_eq))) missing++;
      });
      return { items: items, missing: missing };
    });
  }

  // Собственное окно «Темпа месяца»: с 1-го числа месяца за шесть месяцев до
  // месяца «По» до конца месяца «По». Ключ запроса зависит только от месяца
  // «По» и валюты — смена «С» не перезапрашивает (срабатывает кэш).
  function w1PaceMonths(toStr) {
    var y = parseInt(toStr.slice(0, 4), 10);
    var m = parseInt(toStr.slice(5, 7), 10) - 1;
    var months = [];
    for (var k = 6; k >= 0; k--) {
      var mm = m - k;
      var yy = y;
      while (mm < 0) { mm += 12; yy -= 1; }
      months.push({ y: yy, m: mm, key: yy + '-' + pad2(mm + 1) });
    }
    return months; // от старого к выбранному (последний)
  }

  function w1LoadPaceExpenses(period) {
    var months = w1PaceMonths(period.to);
    var first = months[0];
    var last = months[months.length - 1];
    var lastDay = new Date(Date.UTC(last.y, last.m + 1, 0)).getUTCDate();
    return Promise.all([
      fetchAllOperations({
        from: first.key + '-01T00:00:00', to: last.key + '-' + pad2(lastDay) + 'T23:59:59', eq_currency: period.eq,
      }),
      w1LoadTransferSet(),
    ]).then(function (res) {
      if (!res[0] || !res[1]) return null;
      var all = w1ExpenseItems(res[0].operations, res[1]);
      return { items: all.items, missing: all.missing, months: months };
    });
  }

  function w1Missing(count, text) {
    return count > 0 ? '<div class="treemap-note">' + escapeHtml(text) + '</div>' : '';
  }

  // Один набор делегированных обработчиков на все новые разделы (вешается один
  // раз за заход на «Отчёты»): подсказки по data-hint, детализация по
  // data-w1-cat (категория за весь период) и data-w1-day (один день).
  function wireWave1Events() {
    ['view-flow', 'view-top', 'view-cal', 'view-pace'].forEach(function (id) {
      var root = document.getElementById(id);
      if (!root) return;
      root.addEventListener('mousemove', function (ev) {
        var el = ev.target.closest ? ev.target.closest('[data-hint]') : null;
        if (el && root.contains(el)) w1ShowHint(el.getAttribute('data-hint'), ev);
        else if (!(ev.target.closest && ev.target.closest('#pace-svg'))) w1HideHintSoon(); // график «Темпа» ведёт свою подсказку сам
      });
      root.addEventListener('mouseleave', w1HideHint);
      root.addEventListener('click', function (ev) {
        var catEl = ev.target.closest('[data-w1-cat]');
        var p = w1Period();
        if (catEl) {
          w1HideHint();
          goToOperationsForCategory(p.from, p.to, catEl.getAttribute('data-w1-cat'));
          return;
        }
        var dayEl = ev.target.closest('[data-w1-day]');
        if (dayEl) {
          w1HideHint();
          var day = dayEl.getAttribute('data-w1-day');
          goToOperationsForCategory(day, day, null);
        }
      });
      root.addEventListener('change', function (ev) {
        if (ev.target && ev.target.id === 'top-limit') {
          topLimit = parseInt(ev.target.value, 10) || 20;
          renderTop();
        }
      });
    });
  }

  // --- «Поток денег» -------------------------------------------------------
  // Источники слева → центральный узел «Деньги периода» → получатели справа.
  // Прямого «доход → расход» нет сознательно: данных о том, какой доход что
  // оплатил, нет (см. подпись под диаграммой). Суммы — серверные /income и
  // /expense-structure, поэтому равны «Обзору» и «Структуре».
  var FLOW_MAX_SOURCES = 6;
  var FLOW_MAX_TARGETS = 8;
  var FLOW_COLOR_SRC = ['#7a8a5e', '#9fae7f', '#5f6e47'];
  var FLOW_COLOR_CENTER = '#645c50';

  function w1FlowFold(list, max, restName, restColor) {
    if (list.length <= max) return list;
    var head = list.slice(0, max);
    var rest = 0;
    list.slice(max).forEach(function (n) { rest += n.value; });
    // Топ-3 свёрнутых узлов — иконки стопкой на «Остальных» (список уже по убыванию).
    var icons = list.slice(max).map(function (n) { return n.icon; })
      .filter(function (i) { return !!i; }).slice(0, 3);
    head.push({ uuid: null, name: restName, value: rest, color: restColor, icons: icons });
    return head;
  }

  function w1FlowModel(income, structure, iconMap) {
    iconMap = iconMap || {};
    var missing = 0;
    var incMap = {};
    var incList = [];
    income.accounts.forEach(function (a) {
      var v = (a.amount_eq === null || a.amount_eq === undefined || a.amount_eq === '') ? NaN : parseFloat(a.amount_eq);
      if (isNaN(v)) { missing++; return; }
      var s = incMap[a.account_uuid];
      if (!s) {
        s = incMap[a.account_uuid] = { uuid: a.account_uuid, name: a.account_name, value: 0, icon: a.icon_sha256 || iconMap[a.account_uuid] || '' };
        incList.push(s);
      }
      s.value += v;
    });
    var sources = incList.filter(function (s) { return s.value > 0; })
      .sort(function (a, b) { return b.value - a.value; });
    sources.forEach(function (s, i) { s.color = FLOW_COLOR_SRC[i % FLOW_COLOR_SRC.length]; });
    var targets = [];
    structure.categories.forEach(function (c) {
      var v = parseFloat(c.amount_eq);
      if (isNaN(v)) { missing++; return; }
      if (v > 0) targets.push({ uuid: c.account_uuid, name: c.account_name, value: v, icon: c.icon_sha256 || iconMap[c.account_uuid] || '' });
    });
    targets.sort(function (a, b) { return b.value - a.value; });
    targets.forEach(function (t, i) { t.color = treemapTileColor(i); });

    var incomeTotal = 0;
    sources.forEach(function (s) { incomeTotal += s.value; });
    var expenseTotal = 0;
    targets.forEach(function (t) { expenseTotal += t.value; });

    var left = w1FlowFold(sources, FLOW_MAX_SOURCES, 'Прочие доходы', '#a19786');
    var right = w1FlowFold(targets, FLOW_MAX_TARGETS, 'Остальные расходы', '#a19786');
    var diff = incomeTotal - expenseTotal;
    if (diff < -0.005) {
      left = left.concat([{ uuid: null, name: 'Из накоплений', value: -diff, color: '#8c491a' }]);
    } else if (diff > 0.005) {
      right = right.concat([{ uuid: null, name: 'Осталось', value: diff, color: '#5f6e47' }]);
    }
    return {
      left: left, right: right,
      total: Math.max(incomeTotal, expenseTotal),
      incomplete: !!(income.incomplete || structure.incomplete || missing > 0),
    };
  }

  function w1R1(n) { return Math.round(n * 10) / 10; }

  function w1Ribbon(x1, y1, t1, x2, y2, t2, color) {
    var xm = (x1 + x2) / 2;
    return '<path d="M' + x1 + ',' + w1R1(y1) + ' C' + xm + ',' + w1R1(y1) + ' ' + xm + ',' + w1R1(y2) + ' ' + x2 + ',' + w1R1(y2) +
      ' L' + x2 + ',' + w1R1(y2 + t2) + ' C' + xm + ',' + w1R1(y2 + t2) + ' ' + xm + ',' + w1R1(y1 + t1) + ' ' + x1 + ',' + w1R1(y1 + t1) +
      ' Z" fill="' + color + '" fill-opacity="0.35" pointer-events="none"/>';
  }

  // Иконки узла: у обычного — одна, у «Остальных» — до трёх стопкой, каждая
  // следующая закрывает четверть предыдущей. Возвращает ширину стопки и разметку.
  var FLOW_ICON = 16;
  var FLOW_MIN_NODE = 16; // каждый узел достаточно высок для иконки и подписи
  var flowIconSeq = 0;
  function w1FlowIconsOf(n) {
    return n.icons && n.icons.length ? n.icons : (n.icon ? [n.icon] : []);
  }
  function w1FlowIconsSvg(icons, x, y, h, rtl) {
    var step = FLOW_ICON * 0.75;
    var width = FLOW_ICON + (icons.length - 1) * step;
    var x0 = rtl ? x - width : x;
    var cy = y + h / 2;
    var out = '';
    icons.forEach(function (sha, i) {
      var cx = x0 + i * step + FLOW_ICON / 2;
      var id = 'flow-ic-' + (++flowIconSeq);
      out += '<clipPath id="' + id + '"><circle cx="' + w1R1(cx) + '" cy="' + w1R1(cy) + '" r="' + FLOW_ICON / 2 + '"/></clipPath>' +
        '<circle cx="' + w1R1(cx) + '" cy="' + w1R1(cy) + '" r="' + (FLOW_ICON / 2 + 1) + '" fill="var(--sand2)" stroke="var(--bg, #fff)" stroke-width="1"/>' +
        '<image href="/sync/blobs/' + escapeHtml(sha) + '" x="' + w1R1(cx - FLOW_ICON / 2) + '" y="' + w1R1(cy - FLOW_ICON / 2) +
        '" width="' + FLOW_ICON + '" height="' + FLOW_ICON + '" clip-path="url(#' + id + ')"/>';
    });
    return { width: width, svg: out };
  }

  function w1FlowNodeSvg(n, x, y, h, side, total) {
    var hint = n.name + ' — ' + w1MoneyPlain(n.value) + ' (' + w1Pct(n.value, total) + '%)';
    var label = '';
    var iconSvg = '';
    if (h >= 12) {
      var lx = side === 'left' ? x - 6 : x + 20;
      var icons = w1FlowIconsOf(n);
      if (icons.length) {
        var ic = w1FlowIconsSvg(icons, lx, y, h, side === 'left');
        iconSvg = ic.svg;
        lx += (side === 'left' ? -1 : 1) * (ic.width + 5);
      }
      var anchor = side === 'left' ? 'end' : 'start';
      var two = h >= 24;
      var ty = y + h / 2 + (two ? -2 : 4);
      label = '<text x="' + lx + '" y="' + w1R1(ty) + '" text-anchor="' + anchor + '" class="flow-label">' +
        escapeHtml(w1Truncate(n.name, 20)) +
        (two ? '<tspan x="' + lx + '" dy="14" class="flow-label-sum">' + escapeHtml(w1MoneyPlain(n.value)) + '</tspan>' : '') +
        '</text>';
    }
    var clickable = !!n.uuid;
    // Невидимая зона наведения от подписи до полоски: без неё курсор между полоской
    // и подписью (и по краям высокого узла) гасил подсказку и она мигала.
    var hitW = 200;
    var hitX = side === 'left' ? x + 14 - hitW : x;
    var hit = '<rect class="flow-hit" x="' + hitX + '" y="' + w1R1(y - 4) + '" width="' + hitW + '" height="' + w1R1(h + 8) + '" fill="transparent"/>'; // ±4 = половина зазора между узлами: зоны смыкаются
    return '<g class="flow-node' + (clickable ? ' w1-click' : '') + '" data-hint="' + escapeHtml(hint) + '"' +
      (clickable ? ' data-w1-cat="' + escapeHtml(n.uuid) + '"' : '') + '>' + hit +
      '<rect x="' + x + '" y="' + w1R1(y) + '" width="14" height="' + w1R1(h) + '" rx="2" fill="' + n.color + '"/>' +
      iconSvg + label + '</g>';
  }

  function w1FlowSvg(m) {
    var W = 900, H = 340, GAP = 8, NW = 14;
    var xL = 176, xC1 = 440, xC2 = 460, xR = 710;
    var maxGaps = Math.max(m.left.length, m.right.length) - 1;
    var scale = (H - GAP * Math.max(0, maxGaps)) / m.total;
    var ribbons = '';
    var nodes = '';
    var yL = 0, cL = 0, yR = 0, cR = 0;
    m.left.forEach(function (n) {
      var t = n.value * scale;
      var h = Math.max(FLOW_MIN_NODE, t);
      ribbons += w1Ribbon(xL + NW, yL, t, xC1, cL, t, n.color);
      nodes += w1FlowNodeSvg(n, xL, yL, h, 'left', m.total);
      yL += h + GAP;
      cL += t;
    });
    m.right.forEach(function (n) {
      var t = n.value * scale;
      var h = Math.max(FLOW_MIN_NODE, t);
      ribbons += w1Ribbon(xC2, cR, t, xR, yR, t, n.color);
      nodes += w1FlowNodeSvg(n, xR, yR, h, 'right', m.total);
      yR += h + GAP;
      cR += t;
    });
    var center = '<g class="flow-node" data-hint="' + escapeHtml('Деньги периода — ' + w1MoneyPlain(m.total)) + '">' +
      '<rect x="' + xC1 + '" y="0" width="' + (xC2 - xC1) + '" height="' + w1R1(m.total * scale) +
      '" rx="2" fill="' + FLOW_COLOR_CENTER + '"/></g>';
    var height = Math.ceil(Math.max(H, yL - GAP, yR - GAP)) + 4;
    return '<svg class="flow-svg" viewBox="0 0 ' + W + ' ' + height + '" role="img" aria-label="Поток денег">' +
      ribbons + center + nodes + '</svg>';
  }

  // Раскладка телефона (≤720px): те же узлы тремя списками «Пришло/Ушло/Осталось».
  function w1FlowListsHtml(m) {
    function row(n) {
      var clickable = !!n.uuid;
      return '<div class="flow-row' + (clickable ? ' w1-click' : '') + '"' +
        (clickable ? ' data-w1-cat="' + escapeHtml(n.uuid) + '"' : '') + '>' +
        '<span class="flow-row-name">' + w1FlowIconsOf(n).map(function (i, k) {
          return categoryIconHtml(i, 'flow-row-icon' + (k ? ' flow-row-icon-over' : ''));
        }).join('') + escapeHtml(n.name) + '</span>' +
        '<span class="flow-row-sum">' + w1Money(n.value) + ' · ' + w1Pct(n.value, m.total) + '%</span>' +
        '<div class="reports-bar"><div class="reports-bar-fill" style="width:' + Math.min(100, (n.value / m.total) * 100).toFixed(1) +
        '%;background:' + n.color + '"></div></div></div>';
    }
    var came = m.left.filter(function (n) { return n.name !== 'Из накоплений'; });
    var deficit = m.left.filter(function (n) { return n.name === 'Из накоплений'; });
    var went = m.right.filter(function (n) { return n.name !== 'Осталось'; });
    var saved = m.right.filter(function (n) { return n.name === 'Осталось'; });
    var rest = saved.concat(deficit);
    return '<div class="flow-narrow">' +
      '<h3>Пришло</h3>' + came.map(row).join('') +
      '<h3>Ушло</h3>' + went.map(row).join('') +
      (rest.length ? '<h3>' + (saved.length ? 'Осталось' : 'Из накоплений') + '</h3>' + rest.map(row).join('') : '') +
      '</div>';
  }

  function renderFlow(m) {
    var el = document.getElementById('flow-body');
    if (!el) return;
    if (!(m.total > 0)) {
      el.innerHTML = '<p class="wallet-empty">Нет данных за этот период.</p>';
      return;
    }
    el.innerHTML =
      '<div class="flow-head"><span>Деньги периода</span><b>' + (m.incomplete ? '~ ' : '') + w1Money(m.total) + '</b></div>' +
      '<div class="flow-wide">' + w1FlowSvg(m) + '</div>' +
      w1FlowListsHtml(m) +
      '<div class="treemap-note">Ленты показывают объёмы, а не то, чем именно оплачена трата.</div>' +
      (m.incomplete ? '<div class="treemap-note">~ у части операций не нашёлся курс — суммы занижены</div>' : '');
  }

  function refreshFlow() {
    var el = document.getElementById('flow-body');
    if (!el) return;
    el.innerHTML = '<p class="sub">Загрузка…</p>';
    var token = ++w1Tokens.flow;
    var p = w1Period();
    var from = p.from + 'T00:00:00';
    var to = p.to + 'T23:59:59';
    Promise.all([
      fetchReport('income', { from: from, to: to, eq_currency: p.eq }),
      fetchReport('expense-structure', { from: from, to: to, eq_currency: p.eq }),
      // Иконки категорий дохода в /income не приходят — берём из справочника счетов (кэш).
      fetchReport('accounts', {}).catch(function () { return null; }),
    ])
      .then(function (res) {
        if (token !== w1Tokens.flow || !res[0] || !res[1]) return;
        var iconMap = {};
        ((res[2] && res[2].accounts) || []).forEach(function (a) { if (a.icon_sha256) iconMap[a.uuid] = a.icon_sha256; });
        renderFlow(w1FlowModel(res[0], res[1], iconMap));
      })
      .catch(function (err) {
        if (token !== w1Tokens.flow) return;
        el.innerHTML = reportsErrorHtml('Не удалось загрузить поток денег: ' + err.message);
      });
  }

  // --- «Крупнейшие траты» --------------------------------------------------
  // Порог чипа «разовая»: у категории за период не меньше TOP_ONEOFF_MIN_OPS
  // операций расхода, и сумма операции не меньше TOP_ONEOFF_FACTOR × медианы
  // сумм расхода этой категории (медиана — по всем операциям категории
  // периода, не только по показанным). Константы подбираются по реальным данным.
  var TOP_ONEOFF_MIN_OPS = 5;
  var TOP_ONEOFF_FACTOR = 5;
  var topData = null; // {items, missing} последнего успешного ответа — renderTop перерисовывает без сети при смене «Показать»

  function w1TopRank(items) {
    var pos = items.filter(function (it) { return it.eq > 0; });
    var byCat = {};
    var total = 0;
    pos.forEach(function (it) {
      total += it.eq;
      var k = it.row.category_uuid;
      (byCat[k] = byCat[k] || []).push(it.eq);
    });
    var med = {};
    Object.keys(byCat).forEach(function (k) { med[k] = { n: byCat[k].length, m: median(byCat[k]) }; });
    pos.forEach(function (it) {
      var s = med[it.row.category_uuid];
      it.oneOff = s.n >= TOP_ONEOFF_MIN_OPS && it.eq >= TOP_ONEOFF_FACTOR * s.m;
    });
    pos.sort(function (a, b) {
      if (b.eq !== a.eq) return b.eq - a.eq;
      return a.row.date < b.row.date ? 1 : a.row.date > b.row.date ? -1 : 0;
    });
    return { ranked: pos, total: total };
  }

  function w1TopRowHtml(it, total) {
    var r = it.row;
    var native = r.symbol && r.symbol !== eqCurrencySymbol() ? '<small class="top-native">' + fmtNative(r.amount, r.symbol) + '</small>' : '';
    var comment = r.comment ? escapeHtml(r.comment) : '—';
    return '<div class="top-row w1-click"' + (r.category_uuid ? ' data-w1-cat="' + escapeHtml(r.category_uuid) + '"' : '') + '>' +
      '<div class="top-date">' + w1DateRu(it.day) + '</div>' +
      '<div class="top-cat">' + categoryIconHtml(r.icon_sha256) + '<span>' + escapeHtml(r.category_name) + '</span></div>' +
      '<div class="top-comment">' + comment + (it.oneOff ? ' <span class="kpi-chip chip-bad top-chip">разовая</span>' : '') + '</div>' +
      '<div class="top-sum">' + w1Money(it.eq) + native + '</div>' +
      '<div class="top-share">' + ((it.eq / total) * 100).toFixed(1) + '%</div>' +
      '</div>';
  }

  function renderTop() {
    var el = document.getElementById('top-body');
    if (!el || !topData) return;
    var rk = w1TopRank(topData.items);
    var note = w1Missing(topData.missing, '~ у части операций не нашёлся курс — они не попали в список');
    if (!rk.ranked.length) {
      el.innerHTML = '<p class="wallet-empty">Нет расходов за этот период.</p>' + note;
      return;
    }
    var shown = rk.ranked.slice(0, topLimit);
    var shownSum = 0;
    var oneOffCount = 0;
    var oneOffSum = 0;
    shown.forEach(function (it) {
      shownSum += it.eq;
      if (it.oneOff) { oneOffCount++; oneOffSum += it.eq; }
    });
    var options = [10, 20, 50].map(function (n) {
      return '<option value="' + n + '"' + (n === topLimit ? ' selected' : '') + '>' + n + '</option>';
    }).join('');
    el.innerHTML =
      '<div class="section-head top-head"><div class="top-summary">' +
      '<div>Топ-' + shown.length + ' — ' + w1Pct(shownSum, rk.total) + '% расхода периода</div>' +
      (oneOffCount ? '<div class="top-oneoff">Разовые: ' + oneOffCount + ' на сумму ' + w1Money(oneOffSum) + '</div>' : '') +
      '</div><div class="section-head-select"><span>Показать</span>' + pillSelectHtml('top-limit', options) + '</div></div>' +
      '<div class="top-table">' +
      '<div class="top-row top-row-head"><div>Дата</div><div>Категория</div><div>Комментарий</div><div>Сумма</div><div>Доля</div></div>' +
      shown.map(function (it) { return w1TopRowHtml(it, rk.total); }).join('') +
      '</div>' + note;
  }

  function refreshTop() {
    var el = document.getElementById('top-body');
    if (!el) return;
    el.innerHTML = '<p class="sub">Загрузка…</p>';
    var token = ++w1Tokens.top;
    w1LoadPeriodExpenses(w1Period())
      .then(function (data) {
        if (token !== w1Tokens.top || !data) return;
        topData = data;
        renderTop();
      })
      .catch(function (err) {
        if (token !== w1Tokens.top) return;
        el.innerHTML = reportsErrorHtml('Не удалось загрузить крупнейшие траты: ' + err.message);
      });
  }
  // --- «Календарь трат» ----------------------------------------------------
  // Тепловая карта по дням периода: столбец — неделя с понедельника, строка —
  // день недели. Яркость — четыре уровня по квартилям ненулевых дней (одна
  // крупная трата не делает остальные дни неразличимыми), ноль — отдельный
  // нейтральный цвет.
  var calData = null;

  function w1CalModel(data, period) {
    var today = w1Today();
    var days = {};
    var total = 0;
    data.items.forEach(function (it) {
      if (it.eq === 0) return;
      var d = days[it.day] || (days[it.day] = { sum: 0, n: 0, cats: {} });
      d.sum += it.eq;
      d.n++;
      var nm = it.row.category_name || '—';
      d.cats[nm] = (d.cats[nm] || 0) + it.eq;
      total += it.eq;
    });
    var counted = period.to < today ? period.to : today; // правая граница среднего и «дней без трат»
    var countedDays = counted >= period.from ? w1DaysBetween(period.from, counted) + 1 : 0;
    var sums = [];
    Object.keys(days).forEach(function (k) { if (days[k].sum > 0 && k <= counted) sums.push(days[k].sum); });
    sums.sort(function (a, b) { return a - b; });
    var q = [w1Quantile(sums, 0.25), w1Quantile(sums, 0.5), w1Quantile(sums, 0.75)];
    var best = null;
    var zero = 0;
    var streak = 0;
    var longest = 0;
    var countedTotal = 0;
    for (var i = 0; i < countedDays; i++) {
      var day = w1AddDays(period.from, i);
      var s = days[day] ? days[day].sum : 0;
      countedTotal += s > 0 ? s : 0;
      if (s > 0) {
        streak = 0;
        if (!best || s > best.sum) best = { day: day, sum: s };
      } else {
        zero++;
        streak++;
        if (streak > longest) longest = streak;
      }
    }
    return {
      days: days, q: q, today: today, from: period.from, to: period.to,
      total: total, countedDays: countedDays, countedTotal: countedTotal,
      zero: zero, longest: longest, best: best, missing: data.missing,
    };
  }

  function w1CalLevel(sum, q) {
    if (!(sum > 0)) return 0;
    if (sum <= q[0]) return 1;
    if (sum <= q[1]) return 2;
    if (sum <= q[2]) return 3;
    return 4;
  }

  function w1CalGridHtml(m) {
    var startMon = w1AddDays(m.from, -w1Dow(m.from));
    var endSun = w1AddDays(m.to, 6 - w1Dow(m.to));
    var weeks = (w1DaysBetween(startMon, endSun) + 1) / 7;
    var cols = '';
    for (var w = 0; w < weeks; w++) {
      var label = '';
      for (var r = 0; r < 7; r++) {
        var dd = w1AddDays(startMon, w * 7 + r);
        if (dd.slice(8, 10) === '01' && dd >= m.from && dd <= m.to && (w > 0 || dd === m.from)) {
          var mi = parseInt(dd.slice(5, 7), 10) - 1;
          label = RU_MONTH_FULL[mi] + (mi === 0 ? ' ' + dd.slice(0, 4) : '');
        }
      }
      if (w === 0 && !label) label = RU_MONTH_FULL[parseInt(m.from.slice(5, 7), 10) - 1];
      var cells = '';
      for (var rr = 0; rr < 7; rr++) {
        var day = w1AddDays(startMon, w * 7 + rr);
        var info = m.days[day];
        var cls = 'cal-cell';
        var attrs = '';
        if (day < m.from || day > m.to) {
          cls += ' cal-out';
        } else if (day > m.today) {
          cls += ' cal-future';
        } else if (info && info.sum > 0) {
          cls += ' cal-l' + w1CalLevel(info.sum, m.q) + ' w1-click';
          var top = null;
          Object.keys(info.cats).forEach(function (nm) { if (!top || info.cats[nm] > info.cats[top]) top = nm; });
          attrs = ' data-w1-day="' + day + '" data-hint="' +
            escapeHtml(w1DateLong(day) + ' — ' + w1MoneyPlain(info.sum) + ' · ' + info.n + ' опер.' +
              '\nБольше всего: ' + top + ' — ' + w1MoneyPlain(info.cats[top])) + '"';
        } else {
          cls += ' cal-l0';
          attrs = ' data-hint="' + escapeHtml(w1DateLong(day) + ' — трат не было') + '"';
        }
        cells += '<div class="' + cls + '"' + attrs + '></div>';
      }
      cols += '<div class="cal-week"><div class="cal-month">' + escapeHtml(label) + '</div>' + cells + '</div>';
    }
    var dows = WEEKDAY_ABBR.map(function (n) { return '<div class="cal-dow">' + n + '</div>'; }).join('');
    return '<div class="cal-map"><div class="cal-dows"><div class="cal-month"></div>' + dows + '</div>' +
      '<div class="cal-scroll" id="cal-scroll"><div class="cal-weeks">' + cols + '</div></div></div>';
  }

  function renderCalendar() {
    var el = document.getElementById('cal-body');
    if (!el || !calData) return;
    var m = calData;
    if (!(m.total > 0)) {
      el.innerHTML = '<p class="wallet-empty">Нет расходов за этот период.</p>' +
        w1Missing(m.missing, '~ у части операций не нашёлся курс — суммы дней занижены');
      return;
    }
    var avg = m.countedDays ? m.countedTotal / m.countedDays : 0;
    var tiles =
      kpiTileHtml('Самый дорогой день', m.best ? w1Money(m.best.sum) : '—', '', m.best ? w1DateLong(m.best.day) : '') +
      kpiTileHtml('Дней без трат', m.zero + ' из ' + m.countedDays, '',
        m.longest > 0 ? 'самая длинная серия: ' + m.longest + ' дн.' : 'серий без трат нет') +
      kpiTileHtml('В среднем в день', w1Money(avg), '', 'за ' + m.countedDays + ' дн.');
    var legend = '<div class="cal-legend">меньше ' +
      [0, 1, 2, 3, 4].map(function (l) { return '<span class="cal-cell cal-l' + l + '"></span>'; }).join('') + ' больше</div>';
    el.innerHTML = '<div class="kpi-grid cal-kpis">' + tiles + '</div>' + w1CalGridHtml(m) + legend +
      w1Missing(m.missing, '~ у части операций не нашёлся курс — суммы дней занижены');
    calScrollToEnd();
  }

  // Карта открыта на самых свежих неделях. Пока раздел скрыт (display:none),
  // scrollWidth равен 0 — поэтому вызывается ещё и при показе раздела
  // (switchReportsView).
  function calScrollToEnd() {
    var sc = document.getElementById('cal-scroll');
    if (sc && sc.scrollWidth > 0) sc.scrollLeft = sc.scrollWidth;
  }

  // --- «Темп месяца» -------------------------------------------------------
  // Накопительный расход месяца по дням «По» против «обычного темпа» —
  // медианы накопленных расходов за тот же день до шести предыдущих месяцев
  // с расходами (нужно ≥ 2). Медиана, а не среднее: один аномальный месяц не
  // сдвигает норму. Прогноз = потрачено + обычный остаток месяца с этой точки
  // (линейная экстраполяция врала бы: аренда в начале, крупные платежи в конце).
  var paceModel = null;
  var PACE_MIN_HISTORY = 2;

  function w1DaysInMonth(m) { return new Date(Date.UTC(m.y, m.m + 1, 0)).getUTCDate(); }

  // Выбранная категория «Темпа месяца» (uuid; '' — все расходы). Входит в hash (#…pace?…&cat=).
  var paceCat = '';
  var paceKeepCat = false; // переход со «Структуры расходов»: switchReportsView не сбрасывает категорию
  var paceData = null;

  // Категории окна для списка: те, на которые были расходы, плюс выбранная
  // (она может быть из «Структуры» за период длиннее окна «Темпа»).
  function w1PaceCategories(data) {
    var seen = {};
    var list = [];
    data.items.forEach(function (it) {
      var u = it.row.category_uuid;
      if (u && !seen[u]) { seen[u] = true; list.push({ uuid: u, name: it.row.category_name || '—', icon: it.row.icon_sha256 || '' }); }
    });
    if (paceCat && !seen[paceCat]) {
      var nm = '';
      var ic = '';
      if (lastStructureData) {
        lastStructureData.categories.forEach(function (c) {
          if (c.account_uuid === paceCat) { nm = c.account_name; ic = c.icon_sha256 || ''; }
        });
      }
      list.push({ uuid: paceCat, name: nm || 'Категория', icon: ic });
    }
    list.sort(function (a, b) { return a.name.localeCompare(b.name, 'ru'); });
    return list;
  }

  function w1PaceModel(data, period) {
    var cats = w1PaceCategories(data);
    var items = paceCat ? data.items.filter(function (it) { return it.row.category_uuid === paceCat; }) : data.items;
    var months = data.months;
    var sel = months[months.length - 1];
    var N = w1DaysInMonth(sel);
    var daily = {};
    months.forEach(function (m) { daily[m.key] = {}; });
    items.forEach(function (it) {
      var d = daily[it.day.slice(0, 7)];
      if (!d) return;
      var n = parseInt(it.day.slice(8, 10), 10);
      d[n] = (d[n] || 0) + it.eq;
    });
    // Накопленная сумма по дням 1…N выбранного месяца; у месяца короче N хвост
    // продлевается последним значением, у длиннее — берутся первые N дней.
    function cumulative(m) {
      var arr = [0];
      var acc = 0;
      var len = w1DaysInMonth(m);
      var d = daily[m.key];
      for (var i = 1; i <= N; i++) {
        if (i <= len) acc += d[i] || 0;
        arr.push(acc);
      }
      return { arr: arr, total: acc };
    }
    var cumSel = cumulative(sel).arr;
    var hist = [];
    var histTotal = 0; // сумма полных прошлых месяцев с расходами — для «В среднем за месяц»
    months.slice(0, months.length - 1).forEach(function (m) {
      var c = cumulative(m);
      var full = 0;
      Object.keys(daily[m.key]).forEach(function (k) { full += daily[m.key][k]; });
      if (full > 0) { hist.push(c.arr); histTotal += full; }
    });
    var baseline = null;
    if (hist.length >= PACE_MIN_HISTORY) {
      baseline = [0];
      for (var d = 1; d <= N; d++) baseline.push(median(hist.map(function (h) { return h[d]; })));
    }
    var today = w1Today();
    var state = sel.key > today.slice(0, 7) ? 'future' : sel.key === today.slice(0, 7) ? 'current' : 'closed';
    var cmpDay = state === 'current' ? parseInt(today.slice(8, 10), 10) : N;
    var spent = cumSel[cmpDay];
    var usual = baseline ? baseline[cmpDay] : null;
    var forecast = baseline && state === 'current' ? spent + Math.max(0, baseline[N] - baseline[cmpDay]) : null;
    return {
      sel: sel, N: N, state: state, cmpDay: cmpDay, cumSel: cumSel, hist: hist, baseline: baseline,
      spent: spent, usual: usual, forecast: forecast, missing: data.missing,
      cats: cats, avg: hist.length ? histTotal / hist.length : null,
      hasAny: cumSel[N] > 0 || hist.length > 0,
    };
  }

  function w1NiceMax(v) {
    if (!(v > 0)) return 1;
    var e = Math.pow(10, Math.floor(Math.log(v) / Math.LN10));
    var f = v / e;
    return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * e;
  }

  // Сокращённая сумма для осей и ячеек: «1,2к», «34к», «1,2М» (десятичная запятая, один знак у малых).
  function w1Short(n) {
    function dec(v) { return (v < 10 ? String(Math.round(v * 10) / 10) : String(Math.round(v))).replace('.', ','); }
    if (n >= 1e6) return dec(n / 1e6) + 'М';
    if (n >= 1e3) return dec(n / 1e3) + 'к';
    if (n > 0 && n < 1) return dec(n); // не «0» в закрашенной ячейке
    return String(Math.round(n));
  }

  // Размер viewBox — по раскладке на момент отрисовки: на телефоне уже, чтобы
  // подписи осей не уменьшались вместе с графиком (renderPace).
  var paceW = 900, paceH = 300;
  var PACE_L = 52, PACE_R = 14, PACE_T = 12, PACE_B = 28;

  function w1PaceX(d, N) { return PACE_L + (N > 1 ? (d - 1) / (N - 1) : 0) * (paceW - PACE_L - PACE_R); }

  function w1PaceChartSvg(m) {
    var N = m.N;
    var maxV = m.cumSel[m.cmpDay];
    if (m.forecast !== null) maxV = Math.max(maxV, m.forecast);
    m.hist.forEach(function (h) { maxV = Math.max(maxV, h[N]); });
    if (m.baseline) maxV = Math.max(maxV, m.baseline[N]);
    var yMax = w1NiceMax(maxV);
    function y(v) { return PACE_T + (1 - v / yMax) * (paceH - PACE_T - PACE_B); }
    function pts(arr, from, to) {
      var s = [];
      for (var d = from; d <= to; d++) s.push(w1R1(w1PaceX(d, N)) + ',' + w1R1(y(arr[d])));
      return s.join(' ');
    }
    var grid = '';
    for (var k = 0; k <= 4; k++) {
      var gv = (yMax * k) / 4;
      grid += '<line x1="' + PACE_L + '" x2="' + (paceW - PACE_R) + '" y1="' + w1R1(y(gv)) + '" y2="' + w1R1(y(gv)) +
        '" class="pace-grid"/><text x="' + (PACE_L - 6) + '" y="' + w1R1(y(gv) + 4) + '" text-anchor="end" class="pace-axis">' +
        w1Short(gv) + '</text>';
    }
    var xl = '';
    for (var d = 1; d <= N; d++) {
      if (d === 1 || d === N || (d % 5 === 0 && N - d >= 2)) { // «30» рядом с «31» слипаются
        xl += '<text x="' + w1R1(w1PaceX(d, N)) + '" y="' + (paceH - 8) + '" text-anchor="middle" class="pace-axis">' + d + '</text>';
      }
    }
    var lines = '';
    m.hist.forEach(function (h) { lines += '<polyline class="pace-hist" points="' + pts(h, 1, N) + '"/>'; });
    if (m.baseline) lines += '<polyline class="pace-usual" points="' + pts(m.baseline, 1, N) + '"/>';
    if (m.forecast !== null) {
      lines += '<polyline class="pace-forecast" points="' + w1R1(w1PaceX(m.cmpDay, N)) + ',' + w1R1(y(m.spent)) + ' ' +
        w1R1(w1PaceX(N, N)) + ',' + w1R1(y(m.forecast)) + '"/>';
    }
    lines += '<polyline class="pace-cur" points="' + pts(m.cumSel, 1, m.cmpDay) + '"/>';
    return '<svg class="pace-svg" id="pace-svg" viewBox="0 0 ' + paceW + ' ' + paceH + '" role="img" aria-label="Темп месяца">' +
      grid + xl + lines +
      '<line id="pace-cursor" class="pace-cursor" y1="' + PACE_T + '" y2="' + (paceH - PACE_B) + '" x1="0" x2="0" visibility="hidden"/>' +
      '</svg>';
  }

  function w1PaceTilesHtml(m) {
    var closed = m.state === 'closed';
    var tiles = kpiTileHtml(closed ? 'Итого за месяц' : 'Потрачено', w1Money(m.spent), '',
      closed ? 'за весь месяц' : 'на ' + m.cmpDay + '-е число');
    if (m.baseline) {
      var chip = m.usual > 0 ? kpiChipHtml(String(m.spent), String(m.usual), 'down') : '';
      tiles += kpiTileHtml(closed ? 'Обычно за месяц' : 'Обычно к этому дню', w1Money(m.usual), '', 'медиана прошлых месяцев');
      tiles += kpiTileHtml('Отличие', chip || '—', '', 'от обычного');
      if (m.forecast !== null) tiles += kpiTileHtml('К концу месяца', w1Money(m.forecast), '', 'прогноз');
    }
    // По категории — сколько в среднем уходит за месяц (среднее по прошлым месяцам с расходами).
    if (paceCat && m.avg !== null) {
      tiles += kpiTileHtml('В среднем за месяц', w1Money(m.avg), '', 'по ' + m.hist.length + ' ' + pluralRu(m.hist.length, ['прошлому месяцу', 'прошлым месяцам', 'прошлым месяцам']));
    }
    return '<div class="kpi-grid pace-kpis">' + tiles + '</div>';
  }

  function w1PaceHintText(m, d) {
    var parts = [];
    if (d <= m.cmpDay) parts.push('потрачено ' + w1MoneyPlain(m.cumSel[d]));
    if (m.baseline) parts.push('обычно ' + w1MoneyPlain(m.baseline[d]));
    return d + ' ' + RU_MONTH_GEN[m.sel.m] + ': ' + parts.join(', ');
  }

  // Та же раскладка, что у подсказки «Обзора»: заголовок дня и строки
  // «значок линии — подпись — сумма». Строка «потрачено» — только до дня сравнения.
  function w1PaceHintHtml(m, d) {
    function row(keyCls, label, v) {
      return '<div class="month-chart-tooltip-row"><span><i class="pace-key ' + keyCls + '"></i>' + label + '</span><b>' +
        escapeHtml(w1MoneyPlain(v)) + '</b></div>';
    }
    var rows = '';
    if (d <= m.cmpDay) rows += row('pace-key-cur', 'потрачено', m.cumSel[d]);
    if (m.baseline) rows += row('pace-key-usual', 'обычно', m.baseline[d]);
    if (m.forecast !== null && d >= m.cmpDay) {
      var f = m.spent + (m.forecast - m.spent) * (m.N > m.cmpDay ? (d - m.cmpDay) / (m.N - m.cmpDay) : 0);
      if (d > m.cmpDay) rows += row('pace-key-forecast', 'прогноз', f);
    }
    return '<div class="month-chart-tooltip-title">' + d + ' ' + RU_MONTH_GEN[m.sel.m] + '</div>' + rows;
  }

  function w1WirePace(m) {
    var svg = document.getElementById('pace-svg');
    if (!svg) return;
    var cursor = document.getElementById('pace-cursor');
    function move(ev) {
      var r = svg.getBoundingClientRect();
      if (!r.width) return;
      var vx = ((ev.clientX - r.left) / r.width) * paceW;
      var span = paceW - PACE_L - PACE_R;
      var d = m.N > 1 ? Math.round(((vx - PACE_L) / span) * (m.N - 1)) + 1 : 1;
      d = Math.max(1, Math.min(m.N, d));
      var x = w1R1(w1PaceX(d, m.N));
      cursor.setAttribute('x1', x);
      cursor.setAttribute('x2', x);
      cursor.setAttribute('visibility', 'visible');
      w1ShowHint(w1PaceHintText(m, d), ev, w1PaceHintHtml(m, d));
    }
    svg.addEventListener('pointermove', move);
    svg.addEventListener('pointerdown', move); // касание на телефоне
    svg.addEventListener('pointerleave', function () {
      cursor.setAttribute('visibility', 'hidden');
      w1HideHint();
    });
  }

  function renderPace() {
    var el = document.getElementById('pace-body');
    if (!el || !paceModel) return;
    var m = paceModel;
    var catItems = [{ value: '', label: 'Все категории' }].concat(m.cats.map(function (c) {
      return { value: c.uuid, label: c.name, icon: c.icon };
    }));
    var toolbar = '<div class="pace-toolbar"><span>Категория</span>' +
      pillPickerHtml('pace-cat', catItems, paceCat) + '</div>';
    var caption = toolbar + '<div class="pace-month">Месяц: ' + RU_MONTH_FULL[m.sel.m] + ' ' + m.sel.y + '</div>';
    if (m.state === 'future') {
      el.innerHTML = caption + '<p class="wallet-empty">Этот месяц ещё не начался.</p>';
      w1WirePaceCat();
      return;
    }
    if (!m.hasAny) {
      el.innerHTML = caption + '<p class="wallet-empty">' + (paceCat ? 'Нет расходов по этой категории.' : 'Нет расходов в этом месяце.') + '</p>' +
        w1Missing(m.missing, '~ у части операций не нашёлся курс — суммы занижены');
      w1WirePaceCat();
      return;
    }
    paceW = isMobileLayout() ? 380 : 900;
    paceH = isMobileLayout() ? 260 : 300;
    var legend = '<div class="pace-legend">' +
      '<span><i class="pace-key pace-key-cur"></i>месяц</span>' +
      (m.baseline ? '<span><i class="pace-key pace-key-usual"></i>обычно</span>' : '') +
      (m.forecast !== null ? '<span><i class="pace-key pace-key-forecast"></i>прогноз</span>' : '') +
      (m.hist.length ? '<span><i class="pace-key pace-key-hist"></i>прошлые месяцы</span>' : '') + '</div>';
    el.innerHTML = caption + w1PaceTilesHtml(m) + '<div class="pace-chart">' + w1PaceChartSvg(m) + '</div>' + legend +
      (m.baseline ? '' : '<div class="treemap-note">Мало истории для обычного темпа: нужно хотя бы два прошлых месяца с расходами.</div>') +
      w1Missing(m.missing, '~ у части операций не нашёлся курс — суммы занижены');
    w1WirePace(m);
    w1WirePaceCat();
  }

  function w1WirePaceCat() {
    var sel = document.getElementById('pace-cat');
    if (!sel) return;
    sel.addEventListener('change', function () {
      paceCat = sel.value;
      replaceReportsUrlState('pace'); // категория в адресе: F5 и «Назад» её помнят
      paceApplyCat();
    });
  }

  // Пересобрать модель под текущую категорию без нового запроса.
  function paceApplyCat() {
    if (!paceData) return;
    paceModel = w1PaceModel(paceData, w1Period());
    renderPace();
  }

  function refreshPace() {
    var el = document.getElementById('pace-body');
    if (!el) return;
    el.innerHTML = '<p class="sub">Загрузка…</p>';
    var token = ++w1Tokens.pace;
    var p = w1Period();
    w1LoadPaceExpenses(p)
      .then(function (data) {
        if (token !== w1Tokens.pace || !data) return;
        paceData = data;
        paceModel = w1PaceModel(data, p);
        renderPace();
      })
      .catch(function (err) {
        if (token !== w1Tokens.pace) return;
        el.innerHTML = reportsErrorHtml('Не удалось загрузить темп месяца: ' + err.message);
      });
  }

  function refreshCalendar() {
    var el = document.getElementById('cal-body');
    if (!el) return;
    el.innerHTML = '<p class="sub">Загрузка…</p>';
    var token = ++w1Tokens.cal;
    var p = w1Period();
    w1LoadPeriodExpenses(p)
      .then(function (data) {
        if (token !== w1Tokens.cal || !data) return;
        calData = w1CalModel(data, p);
        renderCalendar();
      })
      .catch(function (err) {
        if (token !== w1Tokens.cal) return;
        el.innerHTML = reportsErrorHtml('Не удалось загрузить календарь трат: ' + err.message);
      });
  }
  // ==========================================================================
  // Новые отчёты, волна 2 (change reports-changes-and-heatmap): «Что
  // изменилось», «Средний чек и частота», «Категории по месяцам», «Ритм
  // недели». Префикс w2. Помощники (w1*, Transfer-множество, окно операций,
  // плавающая подсказка) — из первой волны.
  // ==========================================================================
  var w2Tokens = { change: 0, check: 0, heat: 0, rhythm: 0 };
  var heatMode = 'all'; // «Яркость»: 'all' | 'row' — живёт, пока открыты «Отчёты»
  var rhythmMode = 'avg'; // «Показывать»: 'avg' | 'total'
  var heatData = null;
  var rhythmData = null;
  var W2_HEAT_ROWS = 15;
  var W2_RHYTHM_ROWS = 8;
  var W2_CHANGE_BARS = 8;
  var W2_REASON_MIN_OPS = 3; // «Главная причина» — от трёх операций в каждом периоде
  var W2_DAY_NAMES = ['понедельник', 'вторник', 'среда', 'четверг', 'пятница', 'суббота', 'воскресенье'];
  var W2_DAY_DATIVE = ['понедельникам', 'вторникам', 'средам', 'четвергам', 'пятницам', 'субботам', 'воскресеньям'];

  // Режим сравнения «Сравнить с» — один на все разделы («Обзор», «Что изменилось»,
  // «Средний чек»), запоминается в браузере; по умолчанию — предыдущий период
  // (без сравнения разделы «Что изменилось»/«Средний чек» пусты).
  var CMP_MODE_KEY = 'reportsCmpMode';
  var CMP_MODES = ['none', 'prev', 'year'];
  var CMP_PILL_IDS = ['structure-cmp-mode', 'change-cmp-mode', 'check-cmp-mode'];

  function getCmpModePreference() {
    try {
      var v = localStorage.getItem(CMP_MODE_KEY);
      return CMP_MODES.indexOf(v) >= 0 ? v : 'prev';
    } catch (e) {
      return 'prev';
    }
  }

  function setCmpModePreference(mode) {
    try { localStorage.setItem(CMP_MODE_KEY, mode); } catch (e) { /* приватный режим */ }
  }

  // Режим из адреса при загрузке страницы (F5, ссылка): renderReports() строит пилюли
  // и первый запрос сразу под него, а не под сохранённый выбор.
  var cmpModeFromUrl = null;

  function cmpPillHtml(id) {
    var cur = cmpModeFromUrl || getCmpModePreference();
    function opt(v, label) { return '<option value="' + v + '"' + (v === cur ? ' selected' : '') + '>' + label + '</option>'; }
    return '<div class="section-head-select"><span>Сравнить с</span>' + pillSelectHtml(id,
      opt('none', 'Без сравнения') + opt('prev', 'Предыдущим периодом') + opt('year', 'Тем же периодом год назад')) + '</div>';
  }

  // Выбор в любой из пилюль: остальные подтягиваются, выбор запоминается, отчёты
  // перезапрашиваются. structure-cmp-mode остаётся единственным источником истины.
  function wireCmpPills() {
    CMP_PILL_IDS.forEach(function (id) {
      var input = document.getElementById(id);
      if (!input) return;
      input.addEventListener('change', function () {
        CMP_PILL_IDS.forEach(function (other) { if (other !== id) pillPickerSetValue(other, input.value); });
        setCmpModePreference(input.value);
        replaceReportsUrlState(reportsView); // адрес не должен держать прежний режим — F5 его вернул бы
        refreshPeriod();
      });
    });
  }

  // Период сравнения — тот же, что считает «Обзор» (режим один на все разделы).
  function w2Cmp(p) {
    var mode = document.getElementById('structure-cmp-mode').value;
    var r = computeCmpRange(mode, p.from, p.to);
    return r ? { from: isoDate(r.from), to: isoDate(r.to) } : null;
  }

  function w2Num(s) {
    if (s === null || s === undefined || s === '') return NaN;
    return parseFloat(s);
  }

  // Сумма со знаком: «+15 000 $» / «−3 000 $» (HTML) и то же текстом для подсказок.
  function w2Signed(n) { return (n > 0 ? '+' : n < 0 ? '−' : '') + w1Money(Math.abs(n)); }
  function w2SignedPlain(n) { return (n > 0 ? '+' : n < 0 ? '−' : '') + w1MoneyPlain(Math.abs(n)); }

  // Пять шагов яркости от суммы по корню — небольшие значения не тонут на фоне максимума.
  function w2Level(v, max) {
    if (!(v > 0) || !(max > 0)) return 0;
    return Math.min(5, Math.max(1, Math.ceil(5 * Math.sqrt(v / max))));
  }

  function w2CmpDisabledHtml() {
    return '<p class="wallet-empty">Выберите период сравнения, чтобы увидеть, что изменилось.</p>' +
      '<button type="button" class="btn btn-secondary" data-w2-overview>К «Обзору»</button>';
  }

  // Делегированные обработчики четырёх новых разделов: подсказки (data-hint),
  // детализация (data-w1-cat — вся полоса периода; data-w2-heat — месяц ячейки),
  // кнопка «К «Обзору»» и два переключателя режима.
  function wireWave2Events() {
    ['view-heat', 'view-rhythm', 'view-change', 'view-check'].forEach(function (id) {
      var root = document.getElementById(id);
      if (!root) return;
      root.addEventListener('mousemove', function (ev) {
        var el = ev.target.closest ? ev.target.closest('[data-hint]') : null;
        if (el && root.contains(el)) w1ShowHint(el.getAttribute('data-hint'), ev);
        else w1HideHint();
      });
      root.addEventListener('mouseleave', w1HideHint);
      root.addEventListener('click', function (ev) {
        var t = ev.target;
        if (t.closest('[data-w2-overview]')) {
          pushReportsHistory();
          switchReportsView('over');
          return;
        }
        var cell = t.closest('[data-w2-heat]');
        if (cell) {
          w1HideHint();
          var parts = cell.getAttribute('data-w2-heat').split('|');
          var p = w1Period();
          var ms = parts[1];
          var last = new Date(Date.UTC(parseInt(ms.slice(0, 4), 10), parseInt(ms.slice(5, 7), 10), 0)).getUTCDate();
          var a = ms > p.from ? ms : p.from;
          var me = ms.slice(0, 8) + pad2(last);
          var b = me < p.to ? me : p.to;
          goToOperationsForCategory(a, b, parts[0]);
          return;
        }
        var cat = t.closest('[data-w1-cat]');
        if (cat) {
          w1HideHint();
          var pp = w1Period();
          goToOperationsForCategory(pp.from, pp.to, cat.getAttribute('data-w1-cat'));
        }
      });
      root.addEventListener('change', function (ev) {
        if (ev.target && ev.target.id === 'heat-mode') {
          heatMode = ev.target.value === 'row' ? 'row' : 'all';
          renderHeat();
        } else if (ev.target && ev.target.id === 'rhythm-mode') {
          rhythmMode = ev.target.value === 'total' ? 'total' : 'avg';
          renderRhythm();
        }
      });
    });
  }

  // --- «Что изменилось» ----------------------------------------------------
  // Горизонтальный каскад расхода: «Было» → сдвиги категорий (до 8 с самым
  // большим модулем, от роста к падению) → «Остальное» → «Стало». «Остальное»
  // = (стало − было) − Σ показанных сдвигов, поэтому каскад сходится по
  // построению, даже если сервер отдал лишь топ-20 категорий.
  var changeData = null;

  function w2ChangeModel(nowExp, beforeExp, moves) {
    var now = w2Num(nowExp.total_eq) || 0;
    var before = w2Num(beforeExp.total_eq) || 0;
    var rows = moves.rows.map(function (r) {
      var n = w2Num(r.amount_now_eq) || 0;
      var b = w2Num(r.amount_before_eq) || 0;
      return { uuid: r.account_uuid, name: r.account_name, icon: r.icon_sha256, now: n, before: b, delta: n - b };
    });
    var shown = rows.slice().sort(function (a, b) { return Math.abs(b.delta) - Math.abs(a.delta); })
      .slice(0, W2_CHANGE_BARS)
      .filter(function (r) { return r.delta !== 0; })
      .sort(function (a, b) { return b.delta - a.delta; });
    var sum = 0;
    shown.forEach(function (r) { sum += r.delta; });
    var rest = (now - before) - sum;
    if (Math.abs(rest) < 0.01) rest = 0;
    return {
      now: now, before: before, rows: rows, shown: shown, rest: rest,
      incomplete: !!(nowExp.incomplete || beforeExp.incomplete || moves.incomplete),
    };
  }

  function w2WaterfallHtml(m) {
    var steps = [{ kind: 'total', label: 'Было', value: m.before, from: 0, to: m.before }];
    var c = m.before;
    m.shown.forEach(function (r) {
      steps.push({ kind: r.delta > 0 ? 'up' : 'down', label: r.name, icon: r.icon, uuid: r.uuid, value: r.delta, from: c, to: c + r.delta, row: r });
      c += r.delta;
    });
    if (m.rest !== 0) {
      steps.push({ kind: m.rest > 0 ? 'up' : 'down', label: 'Остальное', value: m.rest, from: c, to: c + m.rest });
      c += m.rest;
    }
    steps.push({ kind: 'total', label: 'Стало', value: m.now, from: 0, to: m.now });
    var lo = 0;
    var hi = 0;
    steps.forEach(function (s) {
      lo = Math.min(lo, s.from, s.to);
      hi = Math.max(hi, s.from, s.to);
    });
    var span = hi - lo || 1;
    function pos(v) { return ((v - lo) / span) * 100; }
    return '<div class="wf">' + steps.map(function (s) {
      var a = Math.min(s.from, s.to);
      var b = Math.max(s.from, s.to);
      var left = pos(a);
      var width = Math.max(0.4, pos(b) - pos(a));
      var cls = s.kind === 'total' ? 'wf-total' : s.kind === 'up' ? 'wf-up' : 'wf-down';
      var valTxt = s.kind === 'total' ? w1Money(s.value) : w2Signed(s.value);
      var hint = s.row
        ? s.label + ': было ' + w1MoneyPlain(s.row.before) + ' → стало ' + w1MoneyPlain(s.row.now) + ' (' + w2SignedPlain(s.value) + ')'
        : s.label + ': ' + (s.kind === 'total' ? w1MoneyPlain(s.value) : w2SignedPlain(s.value));
      var click = s.uuid ? ' w1-click" data-w1-cat="' + escapeHtml(s.uuid) : '';
      return '<div class="wf-row' + click + '" data-hint="' + escapeHtml(hint) + '">' +
        '<div class="wf-label">' + (s.icon ? categoryIconHtml(s.icon) : '') + '<span>' + escapeHtml(w1Truncate(s.label, 28)) + '</span></div>' +
        '<div class="wf-track"><div class="wf-bar ' + cls + '" style="left:' + left.toFixed(2) + '%;width:' + width.toFixed(2) + '%"></div></div>' +
        '<div class="wf-val ' + (s.kind === 'up' ? 'delta-up' : s.kind === 'down' ? 'delta-down' : '') + '">' + valTxt + '</div></div>';
    }).join('') + '</div>';
  }

  function w2ChangeTableHtml(m) {
    var head = '<div class="w2-row w2-change-row w2-head"><div>Категория</div><div class="w2-num">Было</div>' +
      '<div class="w2-num">Стало</div><div class="w2-num">Сдвиг</div><div class="w2-num">%</div></div>';
    var body = m.rows.map(function (r) {
      var pct = r.before === 0 ? 'новая' : r.now === 0 ? 'нет' : (r.delta > 0 ? '+' : r.delta < 0 ? '−' : '') + Math.round(Math.abs(r.delta / r.before) * 100) + '%';
      var cls = r.delta > 0 ? 'delta-up' : r.delta < 0 ? 'delta-down' : '';
      return '<div class="w2-row w2-change-row w1-click" data-w1-cat="' + escapeHtml(r.uuid) + '">' +
        '<div class="w2-name">' + categoryIconHtml(r.icon) + '<span>' + escapeHtml(r.name) + '</span></div>' +
        '<div class="w2-num" data-l="Было">' + w1Money(r.before) + '</div>' +
        '<div class="w2-num" data-l="Стало">' + w1Money(r.now) + '</div>' +
        '<div class="w2-num ' + cls + '" data-l="Сдвиг">' + w2Signed(r.delta) + '</div>' +
        '<div class="w2-num ' + cls + '" data-l="%">' + pct + '</div></div>';
    }).join('');
    return '<div class="w2-table">' + head + body + '</div>';
  }

  function renderChange() {
    var el = document.getElementById('change-body');
    if (!el || !changeData) return;
    var m = changeData;
    if (!m.rows.length) {
      el.innerHTML = '<p class="wallet-empty">Не из чего сравнивать — нет категорий с известной суммой в обоих периодах.</p>';
      return;
    }
    el.innerHTML = w2WaterfallHtml(m) + w2ChangeTableHtml(m) +
      (m.incomplete ? '<div class="treemap-note">~ у части категорий не нашёлся курс в одном из периодов</div>' : '');
  }

  function refreshChange() {
    var el = document.getElementById('change-body');
    if (!el) return;
    var token = ++w2Tokens.change;
    var p = w1Period();
    var cmp = w2Cmp(p);
    if (!cmp) { // без сравнения — ни одного запроса
      changeData = null;
      el.innerHTML = w2CmpDisabledHtml();
      return;
    }
    el.innerHTML = '<p class="sub">Загрузка…</p>';
    var from = p.from + 'T00:00:00';
    var to = p.to + 'T23:59:59';
    var cmpFrom = cmp.from + 'T00:00:00';
    var cmpTo = cmp.to + 'T23:59:59';
    Promise.all([
      fetchReport('expense', { from: from, to: to, eq_currency: p.eq }),
      fetchReport('expense', { from: cmpFrom, to: cmpTo, eq_currency: p.eq }),
      fetchReport('expense-biggest-moves', { from: from, to: to, cmp_from: cmpFrom, cmp_to: cmpTo, eq_currency: p.eq, limit: 20 }),
    ])
      .then(function (res) {
        if (token !== w2Tokens.change || !res[0] || !res[1] || !res[2]) return;
        changeData = w2ChangeModel(res[0], res[1], res[2]);
        renderChange();
      })
      .catch(function (err) {
        if (token !== w2Tokens.change) return;
        el.innerHTML = reportsErrorHtml('Не удалось загрузить изменения: ' + err.message);
      });
  }

  // --- «Средний чек и частота» --------------------------------------------
  // Расход = число операций × средний чек. n и сумма — из /expense-structure
  // (op_count и amount_eq), для сравнения — второй вызов за период сравнения
  // как за обычный. Вклад частоты (n₁−n₀)·a₀ и чека n₁·(a₁−a₀) дают в сумме
  // точное изменение расхода категории; это «вклад», а не причинность.
  var checkData = null;

  function w2CheckRow(r) {
    var amount = w2Num(r.amount_eq);
    var n = r.op_count || 0;
    return {
      uuid: r.account_uuid, name: r.account_name, icon: r.icon_sha256,
      amount: amount, n: n, avg: n > 0 && !isNaN(amount) ? amount / n : NaN,
    };
  }

  function w2CheckModel(main, before) {
    var rows = main.categories.map(w2CheckRow);
    var beforeMap = {};
    if (before) before.categories.forEach(function (r) { beforeMap[r.account_uuid] = w2CheckRow(r); });
    var seen = {};
    rows.forEach(function (r) { seen[r.uuid] = true; });
    if (before) {
      before.categories.forEach(function (r) { // категория только прошлого периода
        if (!seen[r.account_uuid] && (r.op_count || 0) > 0) {
          var z = w2CheckRow(r);
          rows.push({ uuid: z.uuid, name: z.name, icon: z.icon, amount: 0, n: 0, avg: NaN });
        }
      });
    }
    var sumF = 0;
    var sumC = 0;
    var both = 0;
    rows.forEach(function (r) {
      var b = beforeMap[r.uuid];
      r.before = b || null;
      r.reason = '';
      if (!before) return;
      if (r.n === 0 && b && b.n > 0) { r.reason = 'не было операций'; return; }
      if (!b || b.n === 0) { r.reason = r.n > 0 ? 'новая' : ''; return; }
      if (isNaN(r.amount) || isNaN(b.amount)) { r.reason = 'мало данных'; return; }
      r.freq = (r.n - b.n) * b.avg;
      r.chk = r.n * (r.avg - b.avg);
      sumF += r.freq;
      sumC += r.chk;
      both++;
      if (r.n < W2_REASON_MIN_OPS || b.n < W2_REASON_MIN_OPS) { r.reason = 'мало данных'; return; }
      r.reason = Math.abs(r.freq) >= Math.abs(r.chk) ? (r.freq > 0 ? 'чаще' : 'реже') : (r.chk > 0 ? 'дороже' : 'дешевле');
    });
    rows.sort(function (a, b) {
      var x = isNaN(a.amount) ? -Infinity : a.amount;
      var y = isNaN(b.amount) ? -Infinity : b.amount;
      return y - x;
    });
    function totals(rep) {
      var ops = 0;
      rep.categories.forEach(function (r) { ops += r.op_count || 0; });
      var exp = w2Num(rep.total_eq) || 0;
      return { exp: exp, ops: ops, avg: ops > 0 ? exp / ops : 0 };
    }
    return {
      rows: rows, now: totals(main), before: before ? totals(before) : null,
      sumF: sumF, sumC: sumC, both: both, compared: !!before,
      incomplete: !!(main.incomplete || (before && before.incomplete)),
    };
  }

  function w2CheckTilesHtml(m) {
    var b = m.before;
    function chip(now, bef) { return b ? kpiChipHtml(String(now), String(bef), 'down') : ''; }
    return '<div class="kpi-grid check-kpis">' +
      kpiTileHtml('Расход', w1Money(m.now.exp), chip(m.now.exp, b && b.exp), 'за период') +
      kpiTileHtml('Операций', String(m.now.ops), chip(m.now.ops, b && b.ops), 'за период') +
      kpiTileHtml('Средний чек', w1Money(m.now.avg), chip(m.now.avg, b && b.avg), 'расход / операций') +
      '</div>';
  }

  function w2CheckSummaryHtml(m) {
    if (!m.compared) {
      return '<p class="sub">Выберите период сравнения на «Обзоре», чтобы увидеть, что растёт — частота или чек.</p>' +
        '<button type="button" class="btn btn-secondary" data-w2-overview>К «Обзору»</button>';
    }
    if (!m.both) return '';
    var total = m.sumF + m.sumC;
    var head = Math.abs(total) < 0.01 ? 'Расход не изменился' :
      'Расход ' + (total > 0 ? 'вырос' : 'снизился') + ' на ' + w1Money(Math.abs(total));
    return '<p class="check-summary">' + head + ': из-за частоты ' + w2Signed(m.sumF) + ', из-за чека ' + w2Signed(m.sumC) + '</p>';
  }

  function w2CheckTableHtml(m) {
    var cmpCols = m.compared;
    var head = '<div class="w2-row w2-check-row' + (cmpCols ? ' w2-cmp' : '') + ' w2-head"><div>Категория</div>' +
      '<div class="w2-num">Расход</div><div class="w2-num">Операций</div><div class="w2-num">Средний чек</div>' +
      (cmpCols ? '<div class="w2-num">Было операций</div><div class="w2-num">Был чек</div><div class="w2-num">Главная причина</div>' : '') + '</div>';
    var body = m.rows.map(function (r) {
      var b = r.before;
      var amt = isNaN(r.amount) ? '~' : w1Money(r.amount);
      return '<div class="w2-row w2-check-row' + (cmpCols ? ' w2-cmp' : '') + ' w1-click" data-w1-cat="' + escapeHtml(r.uuid) + '">' +
        '<div class="w2-name">' + categoryIconHtml(r.icon) + '<span>' + escapeHtml(r.name) + '</span></div>' +
        '<div class="w2-num" data-l="Расход">' + amt + '</div>' +
        '<div class="w2-num" data-l="Операций">' + r.n + '</div>' +
        '<div class="w2-num" data-l="Средний чек">' + (isNaN(r.avg) ? '—' : w1Money(r.avg)) + '</div>' +
        (cmpCols
          ? '<div class="w2-num w2-sub" data-l="Было операций">' + (b ? b.n : 0) + '</div>' +
            '<div class="w2-num w2-sub" data-l="Был чек">' + (b && !isNaN(b.avg) ? w1Money(b.avg) : '—') + '</div>' +
            '<div class="w2-num w2-sub" data-l="Главная причина">' + escapeHtml(r.reason || '—') + '</div>'
          : '') + '</div>';
    }).join('');
    return '<div class="w2-table">' + head + body + '</div>';
  }

  function renderCheck() {
    var el = document.getElementById('check-body');
    if (!el || !checkData) return;
    var m = checkData;
    if (!m.rows.length || !(m.now.exp > 0 || m.now.ops > 0)) {
      el.innerHTML = '<p class="wallet-empty">Нет расходов за этот период.</p>';
      return;
    }
    el.innerHTML = w2CheckTilesHtml(m) + w2CheckSummaryHtml(m) + w2CheckTableHtml(m) +
      (m.incomplete ? '<div class="treemap-note">~ у части категорий не нашёлся курс — суммы занижены</div>' : '');
  }

  function refreshCheck() {
    var el = document.getElementById('check-body');
    if (!el) return;
    el.innerHTML = '<p class="sub">Загрузка…</p>';
    var token = ++w2Tokens.check;
    var p = w1Period();
    var cmp = w2Cmp(p);
    // Основной запрос — тот же, что у «Структуры» (с cmp_*, если сравнение
    // включено): один сетевой вызов на оба раздела.
    var params = { from: p.from + 'T00:00:00', to: p.to + 'T23:59:59', eq_currency: p.eq };
    if (cmp) {
      params.cmp_from = cmp.from + 'T00:00:00';
      params.cmp_to = cmp.to + 'T23:59:59';
    }
    var reqs = [fetchReport('expense-structure', params)];
    if (cmp) {
      reqs.push(fetchReport('expense-structure', { from: cmp.from + 'T00:00:00', to: cmp.to + 'T23:59:59', eq_currency: p.eq }));
    }
    Promise.all(reqs)
      .then(function (res) {
        if (token !== w2Tokens.check || !res[0] || (cmp && !res[1])) return;
        checkData = w2CheckModel(res[0], cmp ? res[1] : null);
        renderCheck();
      })
      .catch(function (err) {
        if (token !== w2Tokens.check) return;
        el.innerHTML = reportsErrorHtml('Не удалось загрузить средний чек и частоту: ' + err.message);
      });
  }

  // --- «Категории по месяцам» ---------------------------------------------
  // Тепловая карта: строка — категория (до 15 + «Остальные» + «Итого»),
  // столбец — календарный месяц. Данные — серверный /expense-by-category-by-month
  // (итоги категорий равны «Структуре»), в браузере только свёртка «Остальных».
  function w2MonthHead(ms) { return MONTH_ABBR[parseInt(ms.slice(5, 7), 10) - 1] + ' ' + ms.slice(2, 4); }
  function w2MonthLong(ms) { return RU_MONTH_FULL[parseInt(ms.slice(5, 7), 10) - 1] + ' ' + ms.slice(0, 4); }

  function w2HeatModel(data) {
    var months = data.months.map(function (m) { return m.slice(0, 10); });
    var cats = data.categories.map(function (c) {
      var cells = {};
      var incomplete = false;
      c.months.forEach(function (x) {
        var k = x.month_start.slice(0, 10);
        cells[k] = { v: w2Num(x.amount_eq), n: x.op_count || 0, inc: !!x.incomplete };
        if (x.incomplete) incomplete = true;
      });
      return { uuid: c.account_uuid, name: c.account_name, icon: c.icon_sha256, total: w2Num(c.amount_eq), n: c.op_count || 0, cells: cells, inc: incomplete };
    });
    var top = cats.slice(0, W2_HEAT_ROWS);
    var rest = cats.slice(W2_HEAT_ROWS);
    function fold(list, name) {
      var cells = {};
      var total = 0;
      var n = 0;
      list.forEach(function (c) {
        if (!isNaN(c.total)) total += c.total;
        n += c.n;
        Object.keys(c.cells).forEach(function (k) {
          var x = c.cells[k];
          var t = cells[k] || (cells[k] = { v: 0, n: 0, inc: false });
          if (!isNaN(x.v)) t.v += x.v;
          t.n += x.n;
          if (x.inc) t.inc = true;
        });
      });
      return { uuid: null, name: name, total: total, n: n, cells: cells };
    }
    var any = false;
    data.categories.forEach(function (c) { if (c.months.length) any = true; });
    return {
      months: months, top: top,
      restRow: rest.length ? fold(rest, 'Остальные') : null,
      totalRow: fold(cats, 'Итого'),
      grand: w2Num(data.total_eq) || 0,
      any: any && data.categories.length > 0,
      incomplete: cats.some(function (c) { return c.inc; }) || !!data.incomplete,
    };
  }

  function w2HeatCellText(x) {
    if (!x) return '';
    if (isNaN(x.v)) return '~';
    return (x.v < 0 ? '−' : '') + w1Short(Math.abs(x.v));
  }

  function w2HeatHint(name, ms, x) {
    var pre = x.inc ? '~ ' : '';
    var amt = isNaN(x.v) ? '~' : (x.v < 0 ? '−' : '') + w1MoneyPlain(Math.abs(x.v));
    return name + ' · ' + w2MonthLong(ms) + ': ' + pre + amt + ' · ' + x.n + ' опер.';
  }

  function w2HeatTableHtml(m) {
    var maxAll = 0;
    m.top.forEach(function (c) {
      Object.keys(c.cells).forEach(function (k) { if (c.cells[k].v > maxAll) maxAll = c.cells[k].v; });
    });
    var head = '<tr><th class="heat-name"></th>' + m.months.map(function (ms) {
      return '<th class="heat-mh">' + escapeHtml(w2MonthHead(ms)) + '</th>';
    }).join('') + '<th class="heat-mh heat-sum">За период</th></tr>';
    var rowsHtml = m.top.map(function (c) {
      var rowMax = 0;
      Object.keys(c.cells).forEach(function (k) { if (c.cells[k].v > rowMax) rowMax = c.cells[k].v; });
      var max = heatMode === 'row' ? rowMax : maxAll;
      var tds = m.months.map(function (ms) {
        var x = c.cells[ms];
        if (!x) return '<td class="heat-cell heat-empty"></td>';
        var lvl = isNaN(x.v) || x.v <= 0 ? 0 : w2Level(x.v, max);
        var cls = 'heat-cell' + (x.v < 0 ? ' heat-neg' : lvl ? ' heat-l' + lvl : ' heat-l0');
        var click = x.v > 0 ? ' w1-click" data-w2-heat="' + escapeHtml(c.uuid) + '|' + ms : '';
        return '<td class="' + cls + click + '" data-hint="' + escapeHtml(w2HeatHint(c.name, ms, x)) + '">' + escapeHtml(w2HeatCellText(x)) + '</td>';
      }).join('');
      return '<tr><th class="heat-name w1-click" data-w1-cat="' + escapeHtml(c.uuid) + '" title="' + escapeHtml(c.name) + '">' +
        categoryIconHtml(c.icon) + '<span>' + escapeHtml(c.name) + '</span></th>' + tds +
        '<td class="heat-sum">' + (isNaN(c.total) ? '~' : w1Short(c.total)) + '</td></tr>';
    }).join('');
    function plainRow(row, cls) {
      var tds = m.months.map(function (ms) {
        var x = row.cells[ms];
        return '<td class="heat-plain"' + (x ? ' data-hint="' + escapeHtml(w2HeatHint(row.name, ms, x)) + '"' : '') + '>' + escapeHtml(w2HeatCellText(x)) + '</td>';
      }).join('');
      return '<tr class="' + cls + '"><th class="heat-name"><span>' + escapeHtml(row.name) + '</span></th>' + tds +
        '<td class="heat-sum">' + w1Short(row.total) + '</td></tr>';
    }
    if (m.restRow) rowsHtml += plainRow(m.restRow, 'heat-rest');
    rowsHtml += plainRow(m.totalRow, 'heat-total');
    var mode = '<div class="section-head-select heat-mode-label"><span>Яркость</span>' + pillSelectHtml('heat-mode',
      '<option value="all"' + (heatMode === 'all' ? ' selected' : '') + '>Общая</option>' +
      '<option value="row"' + (heatMode === 'row' ? ' selected' : '') + '>По строке</option>') + '</div>';
    return '<div class="heat-toolbar">' + mode + '</div>' +
      '<div class="heat-scroll" id="heat-scroll"><table class="heat-table"><thead>' + head + '</thead><tbody>' + rowsHtml + '</tbody></table></div>';
  }

  function renderHeat() {
    var el = document.getElementById('heat-body');
    if (!el || !heatData) return;
    var m = heatData;
    if (!m.any) {
      el.innerHTML = '<p class="wallet-empty">Нет расходов за этот период.</p>';
      return;
    }
    el.innerHTML = w2HeatTableHtml(m) +
      (m.incomplete ? '<div class="treemap-note">~ у части операций не нашёлся курс — суммы занижены</div>' : '');
    heatScrollToEnd();
  }

  function heatScrollToEnd() {
    var sc = document.getElementById('heat-scroll');
    if (sc && sc.scrollWidth > 0) sc.scrollLeft = sc.scrollWidth;
  }

  function refreshHeat() {
    var el = document.getElementById('heat-body');
    if (!el) return;
    el.innerHTML = '<p class="sub">Загрузка…</p>';
    var token = ++w2Tokens.heat;
    var p = w1Period();
    fetchReport('expense-by-category-by-month', { from: p.from + 'T00:00:00', to: p.to + 'T23:59:59', eq_currency: p.eq })
      .then(function (data) {
        if (token !== w2Tokens.heat || !data) return;
        heatData = w2HeatModel(data);
        renderHeat();
      })
      .catch(function (err) {
        if (token !== w2Tokens.heat) return;
        el.innerHTML = reportsErrorHtml('Не удалось загрузить расход по месяцам: ' + err.message);
      });
  }

  // --- «Ритм недели» -------------------------------------------------------
  // Матрица «категория × день недели» из операций периода (те же помощники и
  // исключение ног Transfer, что у «Календаря»). «В среднем за день» делит
  // сумму на число таких дней недели в периоде (до сегодня): пять суббот и
  // четыре воскресенья иначе систематически завышают субботу.
  function w2RhythmModel(data, period) {
    var today = w1Today();
    var last = period.to < today ? period.to : today;
    var dowCount = [0, 0, 0, 0, 0, 0, 0];
    if (last >= period.from) {
      var span = w1DaysBetween(period.from, last) + 1;
      for (var i = 0; i < span; i++) dowCount[w1Dow(w1AddDays(period.from, i))]++;
    }
    var cats = {};
    var order = [];
    var all = { cells: [], total: 0 };
    for (var d = 0; d < 7; d++) all.cells.push({ v: 0, n: 0 });
    data.items.forEach(function (it) {
      if (!(it.eq !== 0)) return;
      var dow = w1Dow(it.day);
      var key = it.row.category_uuid || it.row.category_name || '—';
      var c = cats[key];
      if (!c) {
        c = cats[key] = { uuid: it.row.category_uuid || null, name: it.row.category_name || '—', icon: it.row.icon_sha256, cells: [], total: 0 };
        for (var k = 0; k < 7; k++) c.cells.push({ v: 0, n: 0 });
        order.push(c);
      }
      c.cells[dow].v += it.eq;
      c.cells[dow].n++;
      c.total += it.eq;
      all.cells[dow].v += it.eq;
      all.cells[dow].n++;
      all.total += it.eq;
    });
    order.sort(function (a, b) { return b.total - a.total; });
    var top = order.slice(0, W2_RHYTHM_ROWS);
    var restRow = null;
    if (order.length > W2_RHYTHM_ROWS) {
      restRow = { uuid: null, name: 'Остальные', icon: '', cells: [], total: 0 };
      for (var q = 0; q < 7; q++) restRow.cells.push({ v: 0, n: 0 });
      order.slice(W2_RHYTHM_ROWS).forEach(function (c) {
        for (var z = 0; z < 7; z++) { restRow.cells[z].v += c.cells[z].v; restRow.cells[z].n += c.cells[z].n; }
        restRow.total += c.total;
      });
    }
    return { dowCount: dowCount, all: all, top: top, restRow: restRow, total: all.total, missing: data.missing };
  }

  // Значение ячейки в выбранном режиме: NaN — «—» (таких дней в периоде нет).
  function w2RhythmValue(cell, dow, m) {
    if (rhythmMode === 'total') return cell.v;
    return m.dowCount[dow] > 0 ? cell.v / m.dowCount[dow] : NaN;
  }

  function w2RhythmHint(name, dow, cell, m) {
    var v = w2RhythmValue(cell, dow, m);
    return name + ', ' + W2_DAY_NAMES[dow] + ': ' + (isNaN(v) ? '—' : w1MoneyPlain(v)) +
      ' (' + cell.n + ' опер.; таких дней в периоде: ' + m.dowCount[dow] + ')';
  }

  function w2RhythmHtml(m) {
    var rows = m.top.slice();
    if (m.restRow) rows.push(m.restRow);
    var max = 0;
    rows.forEach(function (r) {
      for (var d = 0; d < 7; d++) { var v = w2RhythmValue(r.cells[d], d, m); if (v > max) max = v; }
    });
    var allVals = [];
    var allMax = 0;
    for (var d = 0; d < 7; d++) {
      var v = w2RhythmValue(m.all.cells[d], d, m);
      allVals.push(v);
      if (v > allMax) allMax = v;
    }
    // Подпись — по среднему за день независимо от режима показа.
    var bestDow = -1;
    var bestAvg = 0;
    for (var e = 0; e < 7; e++) {
      if (m.dowCount[e] > 0) {
        var a = m.all.cells[e].v / m.dowCount[e];
        if (a > bestAvg) { bestAvg = a; bestDow = e; }
      }
    }
    var headline = bestDow >= 0
      ? '<p class="rhythm-headline">Больше всего тратите по ' + W2_DAY_DATIVE[bestDow] + ' — ' + w1Money(bestAvg) + ' в среднем</p>' : '';
    var mode = '<div class="section-head-select heat-mode-label"><span>Показывать</span>' + pillSelectHtml('rhythm-mode',
      '<option value="avg"' + (rhythmMode === 'avg' ? ' selected' : '') + '>В среднем за день</option>' +
      '<option value="total"' + (rhythmMode === 'total' ? ' selected' : '') + '>Всего</option>') + '</div>';
    var head = '<div class="rh-row rh-head"><div></div>' + WEEKDAY_ABBR.map(function (n) { return '<div>' + n + '</div>'; }).join('') + '</div>';
    var allRow = '<div class="rh-row rh-all"><div class="rh-name">Все категории</div>' + allVals.map(function (v, dow) {
      var cell = m.all.cells[dow];
      var h = isNaN(v) || !(allMax > 0) ? 0 : Math.max(4, Math.round((v / allMax) * 100));
      return '<div class="rh-allcell"' + (cell.n ? ' data-hint="' + escapeHtml(w2RhythmHint('Все категории', dow, cell, m)) + '"' : '') + '>' +
        '<div class="rh-bar" style="height:' + h + '%"></div><div class="rh-allval">' + (isNaN(v) ? '—' : (v > 0 ? w1Short(v) : '')) + '</div></div>';
    }).join('') + '</div>';
    var body = rows.map(function (r) {
      var cells = r.cells.map(function (cell, dow) {
        var v = w2RhythmValue(cell, dow, m);
        if (isNaN(v)) return '<div class="rh-cell rh-na">—</div>';
        if (!(cell.v > 0)) return '<div class="rh-cell"></div>';
        return '<div class="rh-cell rh-l' + w2Level(v, max) + '" data-hint="' + escapeHtml(w2RhythmHint(r.name, dow, cell, m)) + '">' + escapeHtml(w1Short(v)) + '</div>';
      }).join('');
      var nm = r.uuid
        ? '<div class="rh-name w1-click" data-w1-cat="' + escapeHtml(r.uuid) + '" title="' + escapeHtml(r.name) + '">' + escapeHtml(r.name) + '</div>'
        : '<div class="rh-name">' + escapeHtml(r.name) + '</div>';
      return '<div class="rh-row">' + nm + cells + '</div>';
    }).join('');
    return headline + '<div class="heat-toolbar">' + mode + '</div><div class="rh-matrix">' + head + allRow + body + '</div>';
  }

  function renderRhythm() {
    var el = document.getElementById('rhythm-body');
    if (!el || !rhythmData) return;
    var m = rhythmData;
    if (!(m.total > 0)) {
      el.innerHTML = '<p class="wallet-empty">Нет расходов за этот период.</p>' +
        w1Missing(m.missing, '~ у части операций не нашёлся курс — суммы занижены');
      return;
    }
    el.innerHTML = w2RhythmHtml(m) + w1Missing(m.missing, '~ у части операций не нашёлся курс — суммы занижены');
  }

  function refreshRhythm() {
    var el = document.getElementById('rhythm-body');
    if (!el) return;
    el.innerHTML = '<p class="sub">Загрузка…</p>';
    var token = ++w2Tokens.rhythm;
    var p = w1Period();
    w1LoadPeriodExpenses(p)
      .then(function (data) {
        if (token !== w2Tokens.rhythm || !data) return;
        rhythmData = w2RhythmModel(data, p);
        renderRhythm();
      })
      .catch(function (err) {
        if (token !== w2Tokens.rhythm) return;
        el.innerHTML = reportsErrorHtml('Не удалось загрузить ритм недели: ' + err.message);
      });
  }

  // "Кошельки и остатки" (Design/.../Отчёты - веб (офлайн).html, вид 'wal',
  // по прямому запросу "реализуй Кошельки и остатки из дизайна") — остаток
  // каждого счёта на начало/конец периода, обороты за период и разбивка по
  // валюте.
  //
  // НИ ОДНОЙ новой SQL-функции под сами остатки — переиспользование уже
  // существующего GET /api/reports/balance (см. reports_repo.hpp), тем же
  // приёмом "день ПОСЛЕ конца периода", что и KPI "Обзора" (см. refreshPeriod
  // выше): один раз на periodFrom (то, что накопилось ДО этой даты — как раз
  // "на начало периода", f_balance_to_date считает строго до даты), один раз
  // на день после periodTo ("на конец периода"). Единственный НОВЫЙ запрос —
  // GET /api/reports/wallet-turnover (reports_repo.hpp::wallet_turnover_for_period):
  // "пришло"/"ушло" за период в своей валюте, которых ни у /balance, ни у
  // /income, /expense нет (те либо не про обороты, либо не видят переводов
  // кошелёк -> кошелёк).
  var walletCurrentEqUuid = ''; // eq_currency_uuid последнего /balance — formatEqAmount строк таблицы нужен именно он, не #eq-currency

  // Сортировка таблицы (по прямому запросу) — клик по заголовку столбца, тот
  // же общий приём, что и wireAdminTableSorting у "Пользователей", но БЕЗ
  // перестановки DOM-узлов по текстовому сравнению: тут смешанные валюты и
  // деньги, сортировать нужно по ЧИСЛУ (см. sortWalletRows), а не по тому, как
  // сумма отформатирована на экране. key — 'name' или одно из *EqNum-полей
  // buildWalletRows ('startEqNum'/'inEqNum'/'outEqNum'/'endEqNum' — ПО
  // ЭКВИВАЛЕНТУ, не по своей валюте кошелька: она у разных кошельков разная
  // и несравнима напрямую, по прямому запросу), см. data-sort-key в разметке
  // заголовка (renderReports).
  var walletSort = { key: 'name', dir: 'asc' };

  // Быстрый фильтр (по прямому запросу — "можно вводить и валюту EUR") —
  // текст ищется по названию/типу кошелька И по его валюте (символ, ISO-код,
  // название), см. walletMatchesQuery. Сбрасывается при каждом refreshWalletBalances
  // (новый период) — тот же приём, что у opsState.q в "Списке операций".
  var walletQuery = '';

  // «Скрыть архивные» — необязательный фильтр таблицы «Кошельки и остатки»; выбор
  // запоминается в браузере (по умолчанию архивные видны, как раньше). KPI и
  // «Состояние по валюте» от него не зависят: они и так считают архивные отдельно.
  var WALLET_HIDE_ARCHIVED_KEY = 'walletHideArchived';
  function walletHideArchived() {
    try { return localStorage.getItem(WALLET_HIDE_ARCHIVED_KEY) === '1'; } catch (e) { return false; }
  }
  function setWalletHideArchived(on) {
    try { localStorage.setItem(WALLET_HIDE_ARCHIVED_KEY, on ? '1' : '0'); } catch (e) { /* приватный режим */ }
  }

  // Последние построенные строки (см. buildWalletRows) — клик по заголовку
  // сортировки/ввод в поиск пересортировывают и перефильтровывают ИХ, без
  // повторного похода в сеть (те же данные периода не изменились).
  var walletRowsData = [];

  function balanceRowsByUuid(report) {
    var m = {};
    (report ? report.accounts : []).forEach(function (r) { m[r.account_uuid] = r; });
    return m;
  }

  // Капитальные активы (change capital-assets): asset_type строки
  // wallet-turnover / balance — 1 недвижимость, 2 авто, 3 прочее; null (или
  // поля нет — старый wallet-report) — ликвидный кошелёк (design D7).
  var ASSET_TYPE_LABELS = { 1: 'Недвижимость', 2: 'Авто', 3: 'Прочее' };

  function isAssetRow(w) {
    return w.asset_type !== null && w.asset_type !== undefined;
  }

  function assetTypeLabel(t) {
    return ASSET_TYPE_LABELS[t] || ASSET_TYPE_LABELS[3];
  }

  function walletTagHtml(w, endEq, notInTotal) {
    var tags = '';
    if (isAssetRow(w)) {
      tags += '<span class="wallet-tag wallet-tag-asset">' + assetTypeLabel(w.asset_type).toLowerCase() + '</span>';
      if (notInTotal) tags += '<span class="wallet-tag wallet-tag-asset-out">не в итоге</span>';
    }
    if (w.is_archived) return tags + '<span class="wallet-tag wallet-tag-archived">архивный</span>';
    if (endEq === '') return tags + '<span class="wallet-tag wallet-tag-norate">нет курса</span>';
    return tags;
  }

  // sparkValues — до 12 чисел (own currency, СТАРЫЕ..НОВЫЕ), высота столбца
  // относительно самого большого ПО МОДУЛЮ значения СРЕДИ НИХ (тот же приём,
  // что и WAL.spark в дизайне) — сравнение внутри одного кошелька, не между
  // кошельками с разными оборотами.
  function walletSparkHtml(sparkValues) {
    if (!sparkValues.length) return '';
    var mx = Math.max.apply(null, sparkValues.map(function (v) { return Math.abs(v); })) || 1;
    return sparkValues.map(function (v, i) {
      var h = Math.max(2, Math.round(Math.abs(v) / mx * 26));
      return '<div class="wallet-spark-bar' + (i === sparkValues.length - 1 ? ' current' : '') +
        '" style="height:' + h + 'px"></div>';
    }).join('');
  }

  function walletRowHtml(r) {
    var w = r.w;
    var balCol = parseFloat(r.endAmt) < 0 ? 'var(--exp)' : 'var(--ink)';
    var subText = w.comment ? w.comment + ' · ' + w.symbol : w.symbol;

    return (
      '<div class="wallet-row' + (w.is_archived ? ' archived' : '') +
      '" data-wallet-uuid="' + w.account_uuid + '">' +
      categoryIconHtml(w.icon_sha256, 'wallet-row-icon') +
      '<div class="wallet-row-main">' +
      '<div class="wallet-row-name-line"><span class="wallet-row-name">' + escapeHtml(w.account_name) +
      '</span>' + walletTagHtml(w, r.endEq, r.notInTotal) + '</div>' +
      '<div class="wallet-row-sub">' + escapeHtml(subText) + '</div>' +
      '</div>' +
      '<div class="wallet-spark">' + walletSparkHtml(r.spark) + '</div>' +
      '<div class="wallet-col-amount">' + fmtNative(r.startAmt, w.symbol) + '</div>' +
      '<div class="wallet-col-amount wallet-col-inc">' +
      (parseFloat(w.turnover_in) ? '+' + fmtNative(w.turnover_in, w.symbol) : '—') + '</div>' +
      '<div class="wallet-col-amount wallet-col-exp">' +
      (parseFloat(w.turnover_out) ? '−' + fmtNative(w.turnover_out, w.symbol) : '—') + '</div>' +
      '<div class="wallet-col-end">' +
      '<div style="color:' + balCol + '">' + fmtNative(r.endAmt, w.symbol) + '</div>' +
      '<div class="wallet-col-eq">' + formatEqAmount(w.currency_uuid, walletCurrentEqUuid, r.endEq) + '</div>' +
      '</div></div>'
    );
  }

  // Строит строки таблицы ОДИН раз на период (см. renderWalletTable).
  // *EqNum-поля (startEqNum/inEqNum/outEqNum/endEqNum) существуют специально
  // ради sortWalletRows (по прямому запросу — "сортировка по На конец/
  // Начало/Пришло/Ушло должна быть в эквиваленте, а не валюте кошелька"):
  // "своя" сумма разных кошельков в разных валютах несравнима напрямую,
  // сравнимая величина — только эквивалент. turnover_in_eq/turnover_out_eq
  // сервер отдаёт уже готовыми (wallet-turnover, см. reports_repo.hpp);
  // startEqNum/endEqNum — balance_eq из соответствующего блока
  // balance-at-dates. null (не 0!) — курса вообще не нашлось (см.
  // sortWalletRows, "в конец списка", тот же смысл NULLS LAST, что и в SQL).
  // isoCode/currencyName — из уже загруженного справочника валют
  // (currencyDirectory, см. loadCurrencies), нужны только walletMatchesQuery
  // ниже — сама строка wallet-turnover их не отдаёт (только symbol).
  function buildWalletRows(wallets, balStart, balEnd, sparkByUuid) {
    var startByUuid = balanceRowsByUuid(balStart);
    var endByUuid = balanceRowsByUuid(balEnd);
    return wallets.map(function (w) {
      var startRow = startByUuid[w.account_uuid];
      var endRow = endByUuid[w.account_uuid];
      var startAmt = startRow ? startRow.balance : '0';
      var endAmt = endRow ? endRow.balance : '0';
      var startEq = startRow ? startRow.balance_eq : '';
      var endEq = endRow ? endRow.balance_eq : '';
      var c = currencyDirectory.filter(function (x) { return x.uuid === w.currency_uuid; })[0];
      return {
        w: w,
        isoCode: c ? c.iso_code : '',
        currencyName: c ? c.name : '',
        startAmt: startAmt, startEqNum: startEq === '' ? null : parseFloat(startEq),
        inEqNum: parseFloat(w.turnover_in_eq) || 0,
        outEqNum: parseFloat(w.turnover_out_eq) || 0,
        endAmt: endAmt, endEq: endEq, endEqNum: endEq === '' ? null : parseFloat(endEq),
        spark: sparkByUuid[w.account_uuid] || [],
        // Группа — по asset_type строки wallet-turnover (там все кошельки,
        // и без движения); «не в итоге» — include_in_net_worth строки того же
        // счёта в блоке на конец (design D2): нет строки — нет тега.
        isAsset: isAssetRow(w),
        notInTotal: !!endRow && endRow.include_in_net_worth === false,
      };
    });
  }

  // "можно вводить и валюту EUR" (по прямому запросу) — ищет по названию и
  // типу (comment) кошелька, ЛИБО по его валюте: символу ("₽"), ISO-коду
  // ("EUR") или полному названию ("Евро") разом, без учёта регистра.
  function walletMatchesQuery(r, q) {
    if (!q) return true;
    var hay = (r.w.account_name + ' ' + r.w.comment + ' ' + r.w.symbol + ' ' +
      r.isoCode + ' ' + r.currencyName).toLowerCase();
    return hay.indexOf(q) >= 0;
  }

  function sortWalletRows(rows) {
    var key = walletSort.key;
    var dir = walletSort.dir === 'asc' ? 1 : -1;
    var sorted = rows.slice();
    sorted.sort(function (a, b) {
      if (key === 'name') return a.w.account_name.localeCompare(b.w.account_name, 'ru') * dir;
      var av = a[key], bv = b[key];
      // null — курса не нашлось (см. buildWalletRows) — В КОНЕЦ списка
      // ВСЕГДА, независимо от направления сортировки: тот же смысл
      // "NULLS LAST", что и в ORDER BY ... DESC NULLS LAST у самих SQL-функций.
      if (av === null && bv === null) return 0;
      if (av === null) return 1;
      if (bv === null) return -1;
      return (av - bv) * dir;
    });
    return sorted;
  }

  // Стрелка/подсветка активного заголовка — сама разметка заголовка статична
  // (создаётся один раз в renderReports, см. её же комментарий), перерисовки
  // здесь не требует, только обновление классов/текста стрелки.
  function updateWalletSortHeaderUi() {
    var headEl = document.getElementById('wallet-table-head');
    if (!headEl) return;
    Array.prototype.forEach.call(headEl.querySelectorAll('[data-sort-key]'), function (th) {
      var active = th.getAttribute('data-sort-key') === walletSort.key;
      th.classList.toggle('sorted', active);
      var arrow = th.querySelector('.wallet-sort-arrow');
      if (arrow) arrow.textContent = active ? (walletSort.dir === 'asc' ? '▲' : '▼') : '';
    });
  }

  // Перестраивает саму таблицу из уже построенных walletRowsData — вызывается
  // и после загрузки данных (renderWalletTable), и на каждый клик по
  // заголовку/ввод в поиск (см. wireWalletEvents), БЕЗ повторного похода в
  // сеть — период не менялся, менялись только сортировка/фильтр.
  function renderWalletRowsFromCache() {
    var el = document.getElementById('wallet-table');
    if (!el) return;
    updateWalletSortHeaderUi();
    if (!walletRowsData.length) {
      el.innerHTML = '<p class="wallet-empty">В этом леджере ещё нет ни одного кошелька.</p>';
      return;
    }
    var q = walletQuery.trim().toLowerCase();
    var hideArch = walletHideArchived();
    var filtered = walletRowsData.filter(function (r) {
      return !(hideArch && r.w.is_archived) && walletMatchesQuery(r, q);
    });
    if (!filtered.length) {
      el.innerHTML = q
        ? '<p class="wallet-empty">Ничего не найдено по запросу «' + escapeHtml(walletQuery.trim()) + '».</p>'
        : '<p class="wallet-empty">Все кошельки архивные — уберите «Скрыть архивные», чтобы их увидеть.</p>';
      return;
    }
    // Капитальные активы — отдельной группой «Капитал» после ликвидных;
    // сортировка и поиск действуют внутри каждой группы, пустая группа не
    // показывается (в том числе её заголовок).
    var liquid = filtered.filter(function (r) { return !r.isAsset; });
    var assets = filtered.filter(function (r) { return r.isAsset; });
    el.innerHTML = sortWalletRows(liquid).map(walletRowHtml).join('') +
      (assets.length
        ? '<div class="wallet-group-head">Капитал</div>' + sortWalletRows(assets).map(walletRowHtml).join('')
        : '');
  }

  function renderWalletKpis(balStart, balEnd, wallets) {
    var el = document.getElementById('wallet-kpis');
    if (!el) return;
    // parseFloat здесь — как и в renderOverviewKpis, ТОЛЬКО ради разницы двух
    // уже посчитанных сервером сумм для показа стрелки/подписи, не для
    // хранения или дальнейшего суммирования денег (см. reports_repo.hpp,
    // "деньги — numeric").
    // total_eq с парным change wallet-report capital-assets — только
    // ликвидные кошельки; капитал и «всего с капиталом» — отдельные поля
    // ответа (design D1), в браузере не суммируются.
    var delta = parseFloat(balEnd.total_eq) - parseFloat(balStart.total_eq);
    var deltaSub = (delta >= 0 ? 'выросло на ' : 'уменьшилось на ') + fmtEq(Math.abs(delta).toFixed(2));
    var hasAssets = wallets.some(isAssetRow);
    var liquid = wallets.filter(function (w) { return !isAssetRow(w); });
    var activeCount = liquid.filter(function (w) { return !w.is_archived; }).length;
    var archivedCount = liquid.length - activeCount;

    var firstTiles = hasAssets
      ? kpiTileHtml('Ликвидные', (balEnd.incomplete ? '~ ' : '') + fmtEq(balEnd.total_eq), '',
          'эквивалент в ' + eqCurrencySymbol() + ' на конец периода, без капитала') +
        kpiTileHtml('Капитал', (balEnd.capital_incomplete ? '~ ' : '') + fmtEq(balEnd.capital_eq || '0'), '',
          'оценка активов на конец периода') +
        kpiTileHtml('Всего с капиталом',
          (balEnd.incomplete || balEnd.capital_incomplete ? '~ ' : '') + fmtEq(balEnd.net_worth_eq || balEnd.total_eq), '',
          'ликвидные и капитал')
      : kpiTileHtml('Всего в кошельках', (balEnd.incomplete ? '~ ' : '') + fmtEq(balEnd.total_eq), '',
          'эквивалент в ' + eqCurrencySymbol() + ' на конец периода');

    el.innerHTML =
      firstTiles +
      kpiTileHtml('На начало периода', (balStart.incomplete ? '~ ' : '') + fmtEq(balStart.total_eq), '', deltaSub) +
      kpiTileHtml('Активных кошельков', String(activeCount), '',
        archivedCount ? 'и ' + archivedCount + ' архивный, считается наравне' : 'архивных нет');
  }

  function renderWalletTable(wallets, balStart, balEnd, sparkByUuid) {
    if (!document.getElementById('wallet-table')) return;
    walletRowsData = buildWalletRows(wallets, balStart, balEnd, sparkByUuid);
    renderWalletRowsFromCache();
  }

  // Разбивка по валюте (Design/.../Отчёты - веб (офлайн).html, вид 'wal',
  // WAL.byCur) — сумма остатка НА КОНЕЦ периода по каждой валюте кошельков,
  // архивные не участвуют (тот же фильтр, что у items.filter(!arch) в
  // дизайне). own — сумма в СВОЕЙ валюте нескольких кошельков разом:
  // parseFloat+toFixed по precision этой валюты, тот же приём "для показа",
  // что и delta у KPI выше — сервер каждую отдельную сумму уже посчитал
  // numeric, здесь только текстовое сложение для одной строки интерфейса.
  // Флаг (по прямому запросу) — та же categoryIconHtml/icon_sha256, что и у
  // currencyRowHtml пикера валюты эквивалента выше (см. её комментарий): один
  // и тот же механизм "иконка-флаг валюты", просто в другом месте экрана.
  //
  // Секция называется "Состояние по валюте" (по прямому запросу) — обёрнута
  // в <section id="wallet-currencies-section">, скрывается целиком (не
  // просто пустой grid), если после фильтра нулевых сумм показывать нечего.
  // Валюта с нулевой СВОЕЙ суммой (все кошельки этой валюты в сумме дают 0)
  // не показывается вовсе — по тому же прямому запросу: пустая карточка
  // "0.00 USD" не несёт пользы, только шум.
  //
  // "Курс на дату" — раньше отдельный, всегда показанный KPI-тайл наверху
  // (см. историю renderWalletKpis) — убран как общий и бесполезный сам по
  // себе (просто дата периода, не признак проблемы); дата используется
  // здесь, ТОЧЕЧНО, только там, где курса реально не хватает (см. toLabel
  // ниже) — вместо голого "эквивалент неизвестен".
  function renderWalletCurrencies(wallets, balEnd) {
    var el = document.getElementById('wallet-currencies');
    if (!el) return;
    var section = document.getElementById('wallet-currencies-section');
    var endByUuid = balanceRowsByUuid(balEnd);
    var totalEq = parseFloat(balEnd.total_eq) || 0;
    var toStr = document.getElementById('period-to').value;
    var toDate = new Date(toStr + 'T00:00:00');
    var toLabel = toDate.getDate() + ' ' + RU_MONTH_GEN[toDate.getMonth()] + ' ' + toDate.getFullYear();

    var order = [];
    var groups = {};
    wallets.forEach(function (w) {
      // Капитальные активы в «Состояние по валюте» не входят: база доли —
      // total_eq, а он с capital-assets только ликвидные.
      if (w.is_archived || isAssetRow(w)) return;
      var g = groups[w.currency_uuid];
      if (!g) {
        g = groups[w.currency_uuid] = {
          symbol: w.symbol, precision: parseInt(w.precision, 10) || 0, count: 0, ownSum: 0, eqSum: 0, hasEq: true,
        };
        order.push(w.currency_uuid);
      }
      g.count++;
      var endRow = endByUuid[w.account_uuid];
      g.ownSum += endRow ? parseFloat(endRow.balance) || 0 : 0;
      if (endRow && endRow.balance_eq !== '') g.eqSum += parseFloat(endRow.balance_eq);
      else g.hasEq = false;
    });

    // Валюты, чья своя сумма округляется до нуля на её же precision — не
    // показываем (см. комментарий функции выше). toFixed, не сырое ownSum
    // === 0 — тот же приём "для показа", что и у остального в этой функции:
    // почти-ноль (например -0.00000001 после округлений) не должен считаться
    // ненулевым только из-за погрешности float.
    order = order.filter(function (uuid) {
      var g = groups[uuid];
      return parseFloat(g.ownSum.toFixed(g.precision)) !== 0;
    });

    if (!order.length) {
      el.innerHTML = '';
      if (section) section.hidden = true;
      return;
    }
    if (section) section.hidden = false;
    // Сортировка карточек — по эквиваленту убыв. (по прямому запросу:
    // "нижняя разбивка тоже должна сортироваться в эквиваленте, а не
    // размере валюты" — своя сумма разных валют иначе несравнима), группы
    // без курса (hasEq === false) — в конец, тот же смысл NULLS LAST, что и
    // в sortWalletRows/SQL.
    order.sort(function (uuidA, uuidB) {
      var gA = groups[uuidA], gB = groups[uuidB];
      if (!gA.hasEq && !gB.hasEq) return 0;
      if (!gA.hasEq) return 1;
      if (!gB.hasEq) return -1;
      return gB.eqSum - gA.eqSum;
    });
    el.innerHTML = order.map(function (uuid) {
      var g = groups[uuid];
      // Название валюты — из уже загруженного справочника (loadCurrencies,
      // см. renderReports), по uuid (CurrencyRow.uuid), не по symbol: два
      // разных iso_code вполне могут делить один и тот же символ. Справочник
      // мог ещё не прийти (первая отрисовка "Кошельков" раньше ответа
      // GET /api/reports/currencies) — тогда просто пусто, не падаем.
      var c = currencyDirectory.filter(function (x) { return x.uuid === uuid; })[0];
      var pct = g.hasEq && totalEq > 0 ? Math.round(g.eqSum / totalEq * 100) : 0;
      var barCol = uuid === walletCurrentEqUuid ? 'var(--acc)' : 'var(--inc-bar)';
      // Без курса — карточка слегка розовая (по прямому запросу), тем же
      // тоном, что уже отмечает "нет курса" в таблице кошельков (см.
      // .wallet-tag-norate, style.css) — не новый цвет, тот же признак.
      var cardClass = 'wallet-currency-card' + (g.hasEq ? '' : ' wallet-currency-card-norate');
      return (
        '<div class="' + cardClass + '">' +
        '<div class="wallet-currency-head">' + categoryIconHtml(c ? c.icon_sha256 : '', 'wallet-currency-flag') +
        '<span class="wallet-currency-symbol">' + escapeHtml(g.symbol) +
        '</span><span class="wallet-currency-name">' + escapeHtml(c ? c.name : '') + '</span>' +
        '<span class="wallet-currency-pct">' + (g.hasEq ? pct + '%' : '—') + '</span></div>' +
        '<div class="wallet-currency-bar"><div class="wallet-currency-bar-fill" style="width:' + pct +
        '%;background:' + barCol + '"></div></div>' +
        '<div class="wallet-currency-foot">' +
        '<span class="wallet-currency-own">' + fmtNative(g.ownSum.toFixed(g.precision), g.symbol) + '</span>' +
        '<span class="wallet-currency-eq">' +
        (g.hasEq ? '≈ ' + fmtEq(g.eqSum.toFixed(2)) : 'нет курса на ' + toLabel) +
        '</span></div>' +
        '<div class="wallet-currency-count">' + g.count + ' ' + pluralWallet(g.count) + '</div>' +
        '</div>'
      );
    }).join('');
  }

  function pluralWallet(n) {
    return pluralRu(n, ['кошелёк', 'кошелька', 'кошельков']);
  }

  // Спарклайн 12 месяцев (Design/.../Отчёты - веб (офлайн).html, WAL.mons) —
  // ТЕ ЖЕ 12 дат "день после конца месяца", что и линия остатка на графике
  // "Расход по месяцам" "Обзора" (см. refreshPeriod выше, её же комментарий
  // про setDate(1) ДО setMonth()) — если пользователь уже открывал "Обзор" за
  // этот же period-to, все 12 запросов возьмутся из кэша fetchReport целиком,
  // без похода в сеть. Окно НЕЗАВИСИМО от period-from — тот же принцип
  // "последние 12 месяцев" для контекста, не сам выбранный период.
  function walletSparkDates(toStr) {
    var monthFromDate = new Date(toStr + 'T00:00:00');
    monthFromDate.setDate(1);
    monthFromDate.setMonth(monthFromDate.getMonth() - 11);
    var dates = [];
    var mm = new Date(monthFromDate.getTime());
    for (var i = 0; i < 12; i++) {
      var isLast = i === 11;
      var endDate = isLast ? toStr : lastDayOfMonth(isoDate(mm));
      dates.push(isoDate(addDays(new Date(endDate + 'T00:00:00'), 1)));
      mm.setMonth(mm.getMonth() + 1);
    }
    return dates;
  }

  function refreshWalletBalances() {
    var kpisEl = document.getElementById('wallet-kpis');
    var tableEl = document.getElementById('wallet-table');
    var curEl = document.getElementById('wallet-currencies');
    if (!kpisEl) return; // вкладка 'wal' ещё не построена
    [kpisEl, tableEl].forEach(function (e) { e.innerHTML = '<p class="sub">Загрузка…</p>'; });
    curEl.innerHTML = '';
    // Новый период — прежние сортировка/фильтр к нему не привязаны так же
    // жёстко, как opsState.q у "Списка операций" (тот же приём: сбрасываем
    // ТОЛЬКО поиск, сортировка — предпочтение вида, а не фильтр ПОД период,
    // оставляем как было).
    walletQuery = '';
    var searchEl = document.getElementById('wallet-search');
    if (searchEl) searchEl.value = '';

    var eq = eqCurrencyValue();
    var fromStr = document.getElementById('period-from').value;
    var toStr = document.getElementById('period-to').value;
    // "На конец периода" — f_balance_to_date считает строго ДО даты (см.
    // reports_repo.hpp), поэтому день ПОСЛЕ periodTo, та же логика, что у
    // balanceDate KPI "Обзора" (refreshPeriod выше).
    var balanceEndDate = isoDate(addDays(new Date(toStr + 'T00:00:00'), 1));
    var sparkDates = walletSparkDates(toStr);

    // ОДИН батч-запрос на ВСЕ даты разом (начало периода, конец периода, 12
    // точек спарклайна) — по прямому запросу ("сервер научится отдавать
    // балком за период для нескольких кошельков"): раньше здесь уходило до
    // 14 отдельных GET /api/reports/balance. Дубликаты (последняя точка
    // спарклайна нередко совпадает с концом периода) не убираем — сервер
    // посчитает их одинаково, а код без дедупликации проще; индексы 0/1 —
    // начало/конец, дальше — все 12 точек спарклайна В ТОМ ЖЕ ПОРЯДКЕ, что
    // и sparkDates (см. reports_repo.hpp у balances_at_dates — гарантия
    // "ровно один блок на дату, в исходном порядке").
    var allDates = [fromStr, balanceEndDate].concat(sparkDates);

    Promise.all([
      fetchReport('wallet-turnover', { from: fromStr + 'T00:00:00', to: toStr + 'T23:59:59', eq_currency: eq }),
      fetchReport('balance-at-dates', { dates: allDates.join(','), eq_currency: eq }),
    ])
      .then(function (results) {
        var turnover = results[0], batch = results[1];
        if (!turnover || !batch) return; // один из двух — 401, renderLogin() уже вызван внутри fetchReport
        var wallets = turnover.wallets;
        var balStart = batch.dates[0];
        var balEnd = batch.dates[1];
        var sparkBlocks = batch.dates.slice(2);
        walletCurrentEqUuid = batch.eq_currency_uuid;

        renderWalletKpis(balStart, balEnd, wallets);

        var sparkByUuid = {};
        wallets.forEach(function (w) { sparkByUuid[w.account_uuid] = []; });
        sparkBlocks.forEach(function (block) {
          var byUuid = balanceRowsByUuid(block);
          wallets.forEach(function (w) {
            var row = byUuid[w.account_uuid];
            sparkByUuid[w.account_uuid].push(row ? parseFloat(row.balance) || 0 : 0);
          });
        });
        renderWalletTable(wallets, balStart, balEnd, sparkByUuid);
        renderWalletCurrencies(wallets, balEnd);
      })
      .catch(function (err) {
        var msg = reportsErrorHtml('Не удалось загрузить кошельки: ' + err.message);
        kpisEl.innerHTML = msg;
        tableEl.innerHTML = '';
      });
  }

  // Три делегированных обработчика — строки таблицы (переход в "Список
  // операций"), заголовок (сортировка) и поле поиска (фильтр). Заголовок и
  // поле поиска — статичная разметка, созданная один раз в renderReports (не
  // перестраивается при refreshWalletBalances, в отличие от #wallet-table),
  // поэтому слушатель на них вешается ровно один раз за весь заход на
  // "Отчёты" — тот же приём, что и wireCatsEvents/wireOpsEvents.
  function wireWalletEvents() {
    var tableEl = document.getElementById('wallet-table');
    if (tableEl) {
      tableEl.addEventListener('click', function (ev) {
        var row = ev.target.closest('[data-wallet-uuid]');
        if (row) goToOperationsForWallet(row.getAttribute('data-wallet-uuid'));
      });
    }

    var headEl = document.getElementById('wallet-table-head');
    if (headEl) {
      headEl.addEventListener('click', function (ev) {
        var th = ev.target.closest('[data-sort-key]');
        if (!th) return;
        var key = th.getAttribute('data-sort-key');
        if (walletSort.key === key) {
          walletSort.dir = walletSort.dir === 'asc' ? 'desc' : 'asc';
        } else {
          // Деньги — по убыванию первым кликом (крупнейший кошелёк сверху),
          // название — по возрастанию (А→Я): тот же выбор направления "по
          // умолчанию", что интуитивно ждут от каждого типа колонки.
          walletSort.key = key;
          walletSort.dir = key === 'name' ? 'asc' : 'desc';
        }
        renderWalletRowsFromCache();
      });
    }

    var searchEl = document.getElementById('wallet-search');
    if (searchEl) {
      searchEl.addEventListener('input', function () {
        walletQuery = searchEl.value;
        renderWalletRowsFromCache();
      });
    }
    var hideArchEl = document.getElementById('wallet-hide-archived');
    if (hideArchEl) {
      hideArchEl.addEventListener('change', function () {
        setWalletHideArchived(hideArchEl.checked);
        renderWalletRowsFromCache();
      });
    }
  }

  // --- "Капитал" (view 'cap', change capital-assets) ----------------------
  // Капитальные активы — кошельки с отметкой «Капитальный актив» (квартира,
  // машина, прочее; заводятся на телефоне). Источник — GET /api/reports/assets
  // (wallet-report, reportAssets): по активу вложено, переоценка всего и за
  // период, оценка на конец и доходность — всё посчитано сервером.
  //
  // Архивные активы (проданные) экран не показывает ни в таблице, ни в
  // плитках, поэтому плитки — сумма *_eq НЕархивных строк, а не итоги ответа
  // (те — по всем активам). Строки уже округлены сервером, так что сумма
  // строк совпадает с его итогом, когда архивных нет. 404 — wallet-report ещё
  // без ручки (design D7): пустой экран, не ошибка.
  var capitalEqCurrencyUuid = ''; // eq_currency_uuid ответа — formatEqAmount сравнивает с ним валюту актива
  var capitalEqDecimals = 2; // знаков у эквивалента — по строке итога ответа (precision валюты эквивалента)

  function capitalSignedEq(numStr) {
    var v = parseFloat(numStr) || 0;
    return (v > 0 ? '+' : v < 0 ? '−' : '') + fmtEq(Math.abs(v).toFixed(capitalEqDecimals));
  }

  function capitalSignedNative(numStr, symbol) {
    var v = parseFloat(numStr) || 0;
    return (v > 0 ? '+' : v < 0 ? '−' : '') + fmtNative(String(numStr).replace(/^-/, ''), symbol);
  }

  function capitalEmptyHtml() {
    return '<p class="wallet-empty">Капитальных активов пока нет.<br>' +
      'Актив заводится в приложении на телефоне: кошелёк с отметкой «Капитальный актив».</p>';
  }

  function capitalSum(rows, field) {
    var sum = 0, incomplete = false;
    rows.forEach(function (r) {
      if (r[field] === null || r[field] === undefined || r[field] === '') incomplete = true;
      else sum += parseFloat(r[field]);
    });
    return { value: sum.toFixed(capitalEqDecimals), incomplete: incomplete };
  }

  function renderCapitalKpis(rows) {
    var el = document.getElementById('capital-kpis');
    var value = capitalSum(rows, 'value_eq');
    var invested = capitalSum(rows, 'invested_eq');
    var rt = capitalSum(rows, 'revaluation_total_eq');
    var rp = capitalSum(rows, 'revaluation_period_eq');
    el.innerHTML =
      kpiTileHtml('Капитал', (value.incomplete ? '~ ' : '') + fmtEq(value.value), '', 'оценка на конец периода') +
      kpiTileHtml('Вложено', (invested.incomplete ? '~ ' : '') + fmtEq(invested.value), '',
        'переводы в активы минус выводы') +
      kpiTileHtml('Переоценка', (rt.incomplete ? '~ ' : '') + capitalSignedEq(rt.value), '',
        'за период: ' + (rp.incomplete ? '~ ' : '') + capitalSignedEq(rp.value));
  }

  function capitalRowHtml(r) {
    var period = parseFloat(r.revaluation_period)
      ? capitalSignedNative(r.revaluation_period, r.symbol) : '—';
    var pct = r.return_pct === null || r.return_pct === undefined ? '—'
      : (parseFloat(r.return_pct) > 0 ? '+' : parseFloat(r.return_pct) < 0 ? '−' : '') +
        String(r.return_pct).replace(/^-/, '') + ' %';
    var pctCls = parseFloat(r.return_pct) > 0 ? ' capital-up' : parseFloat(r.return_pct) < 0 ? ' capital-down' : '';
    return (
      '<div class="capital-row" data-asset-uuid="' + r.account_uuid + '">' +
      categoryIconHtml(r.icon_sha256, 'wallet-row-icon') +
      '<div class="wallet-row-main">' +
      '<div class="wallet-row-name-line"><span class="wallet-row-name">' + escapeHtml(r.account_name) + '</span>' +
      (r.include_in_net_worth === false ? '<span class="wallet-tag wallet-tag-asset-out">не в итоге</span>' : '') +
      '</div>' +
      '<div class="wallet-row-sub">' + assetTypeLabel(r.asset_type) + ' · ' + escapeHtml(r.symbol) + '</div>' +
      '</div>' +
      '<div class="wallet-col-amount capital-col-wide">' + fmtNative(r.invested, r.symbol) + '</div>' +
      '<div class="wallet-col-amount capital-col-wide">' + capitalSignedNative(r.revaluation_total, r.symbol) + '</div>' +
      '<div class="wallet-col-amount capital-col-wide">' + period + '</div>' +
      '<div class="wallet-col-end">' +
      '<div>' + fmtNative(r.value, r.symbol) + '</div>' +
      '<div class="wallet-col-eq">' +
      formatEqAmount(r.currency_uuid, capitalEqCurrencyUuid, r.value_eq === null ? '' : r.value_eq) + '</div>' +
      '</div>' +
      '<div class="capital-col-pct' + pctCls + '">' + pct + '</div>' +
      '</div>'
    );
  }

  function renderCapital(data) {
    var kpisEl = document.getElementById('capital-kpis');
    var tableEl = document.getElementById('capital-table');
    capitalEqCurrencyUuid = data.eq_currency_uuid;
    capitalEqDecimals = (String(data.value_eq).split('.')[1] || '').length;
    // Порядок — сервер (value_eq убыв., NULLS LAST, затем имя).
    var capitalRows = data.assets.filter(function (r) { return !r.is_archived; });
    if (!capitalRows.length) {
      kpisEl.innerHTML = '';
      tableEl.innerHTML = capitalEmptyHtml();
      return;
    }
    renderCapitalKpis(capitalRows);
    tableEl.innerHTML =
      '<div class="capital-table-head">' +
      '<span></span><span>Актив</span>' +
      '<span class="capital-col-wide">Вложено</span>' +
      '<span class="capital-col-wide">Переоценка</span>' +
      '<span class="capital-col-wide">За период</span>' +
      '<span>Оценка</span><span>Доходность</span>' +
      '</div>' +
      capitalRows.map(capitalRowHtml).join('');
  }

  function refreshCapital() {
    var kpisEl = document.getElementById('capital-kpis');
    var tableEl = document.getElementById('capital-table');
    if (!kpisEl) return; // вкладка 'cap' ещё не построена
    kpisEl.innerHTML = '<p class="sub">Загрузка…</p>';
    tableEl.innerHTML = '';
    var fromStr = document.getElementById('period-from').value;
    var toStr = document.getElementById('period-to').value;
    fetchReport('assets', { from: fromStr + 'T00:00:00', to: toStr + 'T23:59:59', eq_currency: eqCurrencyValue() })
      .then(function (data) { if (data) renderCapital(data); }) // null — 401, renderLogin() уже вызван
      .catch(function (err) {
        if (err.status === 404) {
          kpisEl.innerHTML = '';
          tableEl.innerHTML = capitalEmptyHtml();
          return;
        }
        kpisEl.innerHTML = reportsErrorHtml('Не удалось загрузить капитал: ' + err.message);
        tableEl.innerHTML = '';
      });
  }

  // Клик по активу — «Список операций» того же периода с фильтром по нему
  // (вложения и переоценки), тот же путь с «← Назад», что у кошелька.
  function wireCapitalEvents() {
    var tableEl = document.getElementById('capital-table');
    if (!tableEl) return;
    tableEl.addEventListener('click', function (ev) {
      var row = ev.target.closest('[data-asset-uuid]');
      if (row) goToOperationsForWallet(row.getAttribute('data-asset-uuid'));
    });
  }

  // --- "Доступ и приглашения" (view 'acc') --------------------------------
  // org/docs/TODO_mobile_sync.md, Фаза 6 — перенос экрана `acc` из
  // Design/.../Отчёты - веб.dc.html (state.accVals()/ROLES) поверх РЕАЛЬНОГО
  // API (wallet-api /api/ledger/*, см. его README/openapi.yaml), не поверх
  // фейковой клиентской логики макета (там токен — LCG, ничего не уходит на
  // сервер). Три сознательных отступления от макета — см. комментарии у
  // renderAccessRoot()/accessInviteRowHtml() ниже.

  // Те же три роли, что CHECK у ledger_member.role (wallet-api/schema/table/
  // ledger_member.sql) — подписи те же, что ROLES в дизайн-макете.
  var ACCESS_ROLES = {
    owner: ['Владелец', 'может удалить кошелёк и раздать доступ'],
    member: ['Участник', 'добавляет и правит операции'],
    reader: ['Только чтение', 'видит операции и отчёты, не правит'],
  };
  var ACCESS_TTL_OPTIONS = [2, 7, 30];

  // Черновик формы приглашения — переживает refreshAccess() (тот же приём,
  // что reportsView/walletSort), сбрасывается только новым заходом на
  // "Отчёты" целиком (см. renderReports()).
  var accessInviteRole = 'member';
  var accessInviteTtl = 7;
  // Последний загруженный снимок — renderAccessRoot() рисует ЕГО, не ходит
  // в сеть заново: смена роли/срока в форме и "Копировать" — чисто локальные
  // перерисовки (тот же приём, что renderWalletRowsFromCache() поверх
  // закэшированных строк).
  var accessSnapshot = null; // {members, invites, isOwner}
  // Токен приглашения, которое только что создали, — сервер отдаёт его РОВНО
  // ОДИН РАЗ (POST /api/ledger/invites, см. wallet-api/README.md, "Доступ и
  // приглашения") и никогда больше; живёт только в памяти вкладки.
  var accessJustCreated = null; // {id, role, token, created_at, expires_at}
  var accessCopiedId = null; // id только что скопированного приглашения ('new' — для accessJustCreated) — на 1.5с меняет подпись кнопки

  // Тонкая обёртка над apiFetch для JSON-эндпоинтов wallet-api за пределами
  // /api/reports/* (те свои — см. fetchReport выше, с кэшем по query,
  // здесь кэш не нужен — мутации всегда должны бить по свежим данным).
  // null — 401 (renderLogin() уже вызван), {} — успешный ответ без тела
  // (204).
  function apiJson(url, options) {
    return apiFetch(url, options).then(function (res) {
      if (res.status === 401) {
        renderLogin();
        return null;
      }
      if (res.status === 204) return {};
      return res.json().then(function (data) {
        if (!res.ok) {
          var err = new Error(data && data.error ? data.error : 'HTTP ' + res.status);
          err.status = res.status; // даёт вызывающему коду различать причины (см. acceptPendingInviteIfAny)
          err.body = data; // доп. поля ошибки, напр. ledger_empty у 409 приглашения
          throw err;
        }
        return data;
      });
    });
  }

  function accessDate(iso) {
    var d = new Date(iso);
    return isNaN(d.getTime()) ? iso : d.toLocaleDateString('ru-RU', { day: 'numeric', month: 'long', year: 'numeric' });
  }

  function accessPluralDays(n) {
    var a = Math.abs(n) % 100, b = a % 10;
    if (a > 10 && a < 20) return 'дней';
    if (b > 1 && b < 5) return 'дня';
    if (b === 1) return 'день';
    return 'дней';
  }

  function accessRoleBadgeHtml(role) {
    var label = (ACCESS_ROLES[role] || [role])[0];
    var cls = role === 'owner' ? 'admin' : role === 'member' ? 'ok' : 'user';
    return '<span class="badge ' + cls + '">' + escapeHtml(label) + '</span>';
  }

  // Действия рядом со строкой участника — только если СМОТРЯЩИЙ владелец и
  // строка не его собственная; над строкой самого владельца действий нет
  // вовсе (передача владения — из строки ЦЕЛИ, "Сделать владельцем", а не
  // кнопка у самого владельца, как было в макете — см. renderAccessRoot()).
  function accessMemberActionsHtml(m, isOwnerViewer) {
    if (!isOwnerViewer || m.role === 'owner') return '';
    var otherRole = m.role === 'member' ? 'reader' : 'member';
    return (
      '<button type="button" class="btn-chip" data-access-role="' + escapeHtml(m.user_id) + '" ' +
      'data-role="' + otherRole + '">Сделать «' + escapeHtml(ACCESS_ROLES[otherRole][0]) + '»</button>' +
      '<button type="button" class="btn-chip" data-access-transfer="' + escapeHtml(m.user_id) + '" ' +
      'data-email="' + escapeHtml(m.email) + '">Сделать владельцем</button>' +
      '<button type="button" class="link-btn access-danger" data-access-remove="' + escapeHtml(m.user_id) + '" ' +
      'data-email="' + escapeHtml(m.email) + '">Убрать</button>'
    );
  }

  function accessMemberRowHtml(m, isOwnerViewer) {
    var initial = (m.email || '?').trim().charAt(0).toUpperCase() || '?';
    var isSelf = m.user_id === currentUser.id;
    return (
      '<div class="access-member-row">' +
      '<div class="access-member-avatar">' + escapeHtml(initial) + '</div>' +
      '<div class="access-member-info">' +
      '<div class="access-member-email">' + escapeHtml(m.email || '(без почты)') +
      (isSelf ? ' <span class="access-you">— вы</span>' : '') + '</div>' +
      '<div class="access-member-joined">' + accessRoleBadgeHtml(m.role) +
      '<span>с ' + accessDate(m.joined_at) + '</span></div>' +
      '</div>' +
      '<div class="access-member-actions">' + accessMemberActionsHtml(m, isOwnerViewer) + '</div>' +
      '</div>'
    );
  }

  function accessRoleOptionHtml(role) {
    var info = ACCESS_ROLES[role];
    var active = accessInviteRole === role;
    return (
      '<button type="button" class="access-role-option' + (active ? ' active' : '') +
      '" data-access-set-invite-role="' + role + '">' +
      '<span class="access-role-option-dot"><span></span></span>' +
      '<span><span class="access-role-option-name">' + escapeHtml(info[0]) + '</span>' +
      '<span class="access-role-option-sub">' + escapeHtml(info[1]) + '</span></span>' +
      '</button>'
    );
  }

  function accessTtlButtonHtml(days) {
    var active = accessInviteTtl === days;
    return (
      '<button type="button" class="access-ttl-btn' + (active ? ' active' : '') +
      '" data-access-set-ttl="' + days + '">' + days + ' ' + accessPluralDays(days) + '</button>'
    );
  }

  // БЕЗ кнопки "Копировать" — в отличие от макета: сама ссылка нигде не
  // хранится на сервере (см. wallet-api/README.md, "Доступ и приглашения"),
  // GET /api/ledger/invites её не возвращает вовсе, показать повторно
  // нечего. Обычная практика для секретов "показывается один раз" — важнее
  // точного повтора вида макета.
  function accessInviteRowHtml(inv) {
    return (
      '<div class="access-invite-row">' +
      '<div class="access-invite-meta">' + escapeHtml(ACCESS_ROLES[inv.role][0]) + ' · истекает ' +
      accessDate(inv.expires_at) + ' · создано ' + accessDate(inv.created_at) + '</div>' +
      '<div class="access-invite-actions">' +
      '<button type="button" class="link-btn access-danger" data-access-revoke="' +
      escapeHtml(inv.id) + '">Отозвать</button>' +
      '</div></div>'
    );
  }

  function renderAccessRoot() {
    var root = document.getElementById('access-root');
    if (!root || !accessSnapshot) return;
    var members = accessSnapshot.members, invites = accessSnapshot.invites, isOwner = accessSnapshot.isOwner;

    var membersCard =
      '<section class="access-card">' +
      '<h2>Кто имеет доступ</h2>' +
      members.map(function (m) { return accessMemberRowHtml(m, isOwner); }).join('') +
      (isOwner ? '' :
        '<div class="note" style="margin-top:14px">Приглашать новых участников и менять роли ' +
        'может только владелец.</div>') +
      '</section>';

    var sideHtml = '';
    if (isOwner) {
      var newLinkHtml = '';
      if (accessJustCreated) {
        var link = window.location.origin + '/join/' + accessJustCreated.token;
        newLinkHtml =
          '<div class="access-new-link">' +
          '<div class="access-new-link-value">' + escapeHtml(link) + '</div>' +
          '<button type="button" class="btn-chip" style="width:100%;text-align:center" data-access-copy-new>' +
          (accessCopiedId === 'new' ? 'Скопировано' : 'Копировать') + '</button>' +
          '</div>';
      }
      sideHtml +=
        '<section class="access-card">' +
        '<h2>Пригласить человека</h2>' +
        '<p class="sub" style="margin:4px 0 14px">Ссылку можно отправить в любом мессенджере.</p>' +
        '<div class="access-role-options">' + accessRoleOptionHtml('member') + accessRoleOptionHtml('reader') + '</div>' +
        '<div class="access-ttl-row"><span>Срок ссылки</span><div class="access-ttl-group">' +
        ACCESS_TTL_OPTIONS.map(accessTtlButtonHtml).join('') + '</div></div>' +
        '<button type="button" class="btn" style="width:100%;text-align:center;margin-top:0" ' +
        'id="access-generate-btn">Получить ссылку</button>' +
        '<div class="note" style="margin-top:14px">Ссылка одноразовая: первый, кто войдёт по ней через ' +
        'Google, станет участником с выбранной ролью. Пока по ссылке никто не вошёл, её можно отозвать.</div>' +
        newLinkHtml +
        '</section>';

      if (invites.length > 0) {
        sideHtml +=
          '<section class="access-card">' +
          '<h2>Действующие ссылки</h2>' +
          invites.map(accessInviteRowHtml).join('') +
          '</section>';
      }
    }

    root.innerHTML = '<div class="access-grid"><div>' + membersCard + '</div><div>' + sideHtml + '</div></div>';
  }

  // Копирование в буфер (Clipboard API) — по прямому запросу дизайна
  // ("Копировать"/"Скопировано"). Фолбэк на "тихий успех" без API (страница
  // открыта не по https/не на localhost — свойство недоступно вовсе): showText
  // всё равно на секунду покажет "Скопировано", реальный текст в буфере в
  // этом случае не окажется, но пользователь и так видит ссылку целиком
  // рядом и может выделить её руками — не хуже, чем полное отсутствие кнопки.
  function copyAccessLink(link) {
    var done = function () {
      accessCopiedId = 'new';
      renderAccessRoot();
      setTimeout(function () {
        if (accessCopiedId === 'new') { accessCopiedId = null; renderAccessRoot(); }
      }, 1500);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(link).then(done, done);
    } else {
      done();
    }
  }

  function refreshAccess() {
    var root = document.getElementById('access-root');
    root.innerHTML = '<p class="sub">Загрузка…</p>';
    accessSnapshot = null;

    apiFetch('/api/ledger/members', { credentials: 'include' })
      .then(function (res) {
        if (res.status === 401) { renderLogin(); return null; }
        if (res.status === 404) return { noLedger: true }; // у пользователя ещё нет леджера (см. openapi.yaml)
        return res.json().then(function (data) {
          if (!res.ok) throw new Error(data && data.error ? data.error : 'HTTP ' + res.status);
          return data;
        });
      })
      .then(function (data) {
        if (!data) return null; // 401 — renderLogin() уже вызван
        if (data.noLedger) {
          root.innerHTML = '<p class="sub">У вас пока нет кошелька — приглашать/раздавать доступ нечем.</p>';
          return null;
        }
        var me = data.members.filter(function (m) { return m.user_id === currentUser.id; })[0];
        var isOwner = !!me && me.role === 'owner';
        if (!isOwner) {
          // GET /api/ledger/invites — owner only (403 иначе), не владельцу
          // незачем его вообще звать.
          accessSnapshot = { members: data.members, invites: [], isOwner: false };
          renderAccessRoot();
          return null;
        }
        return apiJson('/api/ledger/invites', { credentials: 'include' }).then(function (invData) {
          accessSnapshot = { members: data.members, invites: (invData && invData.invites) || [], isOwner: true };
          renderAccessRoot();
        });
      })
      .catch(function (err) {
        root.innerHTML = reportsErrorHtml('Не удалось загрузить доступ: ' + err.message);
      });
  }

  function wireAccessEvents() {
    var root = document.getElementById('access-root');
    if (!root) return;

    // Один делегирующий слушатель на контейнер, который сам НИКОГДА не
    // заменяется (только его innerHTML, см. renderAccessRoot()) — тот же
    // приём, что wireWalletEvents()/#wallet-table: слушатель переживает
    // любое число перерисовок.
    root.addEventListener('click', function (ev) {
      var el;

      if ((el = ev.target.closest('[data-access-set-invite-role]'))) {
        accessInviteRole = el.getAttribute('data-access-set-invite-role');
        renderAccessRoot();
        return;
      }
      if ((el = ev.target.closest('[data-access-set-ttl]'))) {
        accessInviteTtl = parseInt(el.getAttribute('data-access-set-ttl'), 10);
        renderAccessRoot();
        return;
      }
      if ((el = ev.target.closest('#access-generate-btn'))) {
        el.disabled = true;
        apiJson('/api/ledger/invites', {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ role: accessInviteRole, ttl_days: accessInviteTtl }),
        })
          .then(function (invite) {
            if (!invite) return;
            accessJustCreated = invite;
            accessCopiedId = null;
            return refreshAccess();
          })
          .catch(function (err) { window.alert('Не удалось создать приглашение: ' + err.message); })
          .then(function () { if (el.isConnected) el.disabled = false; });
        return;
      }
      if (ev.target.closest('[data-access-copy-new]') && accessJustCreated) {
        copyAccessLink(window.location.origin + '/join/' + accessJustCreated.token);
        return;
      }
      if ((el = ev.target.closest('[data-access-role]'))) {
        var roleUserId = el.getAttribute('data-access-role');
        var role = el.getAttribute('data-role');
        el.disabled = true;
        apiJson('/api/ledger/members/' + encodeURIComponent(roleUserId), {
          method: 'PATCH',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ role: role }),
        })
          .then(function (res) { if (res) refreshAccess(); else el.disabled = false; })
          .catch(function (err) { window.alert('Не удалось сменить роль: ' + err.message); el.disabled = false; });
        return;
      }
      if ((el = ev.target.closest('[data-access-remove]'))) {
        var removeId = el.getAttribute('data-access-remove');
        var removeEmail = el.getAttribute('data-email');
        if (!window.confirm('Убрать ' + removeEmail + ' из кошелька? Доступ к операциям и отчётам ' +
            'будет отозван немедленно.')) {
          return;
        }
        el.disabled = true;
        apiJson('/api/ledger/members/' + encodeURIComponent(removeId), { method: 'DELETE', credentials: 'include' })
          .then(function (res) { if (res) refreshAccess(); else el.disabled = false; })
          .catch(function (err) { window.alert('Не удалось убрать участника: ' + err.message); el.disabled = false; });
        return;
      }
      if ((el = ev.target.closest('[data-access-transfer]'))) {
        var targetId = el.getAttribute('data-access-transfer');
        var targetEmail = el.getAttribute('data-email');
        if (!window.confirm('Передать владение кошельком пользователю ' + targetEmail + '? Вы сами ' +
            'станете обычным участником — отменить это сможет только новый владелец.')) {
          return;
        }
        el.disabled = true;
        apiJson('/api/ledger/transfer-owner', {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ user_id: targetId }),
        })
          .then(function (res) { if (res) refreshAccess(); else el.disabled = false; })
          .catch(function (err) { window.alert('Не удалось передать владение: ' + err.message); el.disabled = false; });
        return;
      }
      if ((el = ev.target.closest('[data-access-revoke]'))) {
        var inviteId = el.getAttribute('data-access-revoke');
        el.disabled = true;
        apiJson('/api/ledger/invites/' + encodeURIComponent(inviteId), { method: 'DELETE', credentials: 'include' })
          .then(function (res) { if (res) refreshAccess(); else el.disabled = false; })
          .catch(function (err) { window.alert('Не удалось отозвать приглашение: ' + err.message); el.disabled = false; });
        return;
      }
    });
  }

  // --- "Курсы валют" (view 'cur') -----------------------------------------
  // По прямому запросу пользователя — веб-аналог Android-экранов
  // CurrencyPairListActivity/CurrencyPairRateListActivity/RateEditDialog
  // (просмотр валютных пар и истории их курса, добавление/изменение/
  // удаление пары и её курса) поверх РЕАЛЬНОГО API (wallet-api
  // /api/currency-pairs*, см. его README/openapi.yaml) — тем же приёмом
  // структуры, что и "Доступ и приглашения" выше (один корневой div,
  // полная перерисовка его innerHTML на каждое изменение, один делегирующий
  // слушатель кликов). Список пар — исключение: строки (#cur-rows)
  // перерисовываются отдельно от шапки со строкой поиска (тот же приём, что
  // renderWalletRowsFromCache()/#wallet-search) — иначе поле поиска теряло
  // бы фокус на каждое нажатие клавиши.
  //
  // Сознательно НЕ перенесено с Android: загрузка курсов из внешних
  // источников (Yahoo/Frankfurter/ЦБ РФ) и график истории — отдельная,
  // более крупная задача, не входящая в прямой запрос "добавление/удаление/
  // изменение пары и её курса" (см. README wallet-api, "Курсы валют").

  var curPairs = null;          // [] от GET /api/currency-pairs; null — ещё не загружено
  var curQuery = '';            // поиск по списку пар (символ/ISO/название валюты)
  var curAddFormOpen = false;   // открыта ли мини-форма "Добавить пару" (список)
  var curBaseUuid = '';         // выбранная база/квота в форме "Добавить пару" — см. curPairCurrencyPickerHtml
  var curQuoteUuid = '';
  var curDetailPairUuid = null; // null — список пар; иначе — просмотр истории курса этой пары
  var curDetailRates = null;    // [] после загрузки истории текущей пары
  var curRateFormOpen = false;  // открыта ли форма добавления/правки курса (детали)
  var curRateFormEditDate = null; // дата редактируемой строки курса; null — форма для НОВОГО курса
  var curRateFrom = '';         // необязательный фильтр истории (YYYY-MM-DD) — как period-from/-to у отчётов
  var curRateTo = '';
  // Вкладки списка (currency-form-ux, D1): 'pairs' — валютные пары,
  // 'currencies' — справочник валют (currencyDirectory — уже загруженный, без
  // нового запроса). Форма валюты — модальное окно #cur-currency-dialog (D2).
  // curCurrencyForm — null или {uuid|null, name, iso_code, symbol, precision,
  // icon_uuid, icon_sha256, show_in_equivalent, auto, errors}: uuid null —
  // новая валюта; auto — поля, заполненные каталогом (D3), их можно
  // перезаписать следующим пресетом; errors — {name, iso_code, icon, form} (D6).
  var curTab = 'pairs';
  var curCurrencyForm = null;
  var curCurrencyIconPickerOpen = false;
  var curIconQuery = '';          // строка "Поиск флага" (D5)
  var curCurrenciesError = '';    // ошибка удаления валюты — строкой над таблицей (D6)
  var curFlagIcons = null;        // null — грузятся; [] — иконки-флаги (icon_type 1) из GET /api/reports/icons
  var curFlagIconsError = '';

  // Вкладка «Маршруты пересчёта» (change currency-conversion-routes, REST
  // wallet-api /api/currency-routes*). Маршрут — путь из 3–4 валют
  // «BTC → EUR → RUB»: клиент присылает только uuid валют, пары и направление
  // шагов подбирает сервер. curRoutes — null (ещё не загружено) или массив
  // элементов GET /api/currency-routes; ошибка загрузки изолирована на вкладке
  // (curRoutesError), форма — состояние curRoute* (путь curRoutePath: 3–4 uuid,
  // '' — валюта не выбрана).
  var curRoutes = null;
  var curRoutesError = '';        // «Не удалось загрузить маршруты: …» — только на вкладке маршрутов
  var curRouteListError = '';     // ошибка удаления маршрута — строкой над таблицей
  var curRouteFormOpen = false;
  var curRoutePath = ['', '', ''];
  var curRouteFormError = '';

  // Каталог популярных валют для автозаполнения формы новой валюты (D3).
  // flag — слова для поиска иконки-флага по её имени (curFindPresetFlag):
  // ISO-код и страна по-английски, как в именах флагов seed.json телефона
  // ("Flag GEL", "Flag Euro", "Croatian flag"). Точность — минорная
  // единица ISO 4217; у криптовалют — 8, максимум формы.
  var CURRENCY_PRESETS = [
    { iso: 'USD', name: 'Доллар США', symbol: '$', precision: 2, flag: ['USD', 'United States', 'USA', 'America', 'American'] },
    { iso: 'EUR', name: 'Евро', symbol: '€', precision: 2, flag: ['EUR', 'Euro', 'EU', 'Europe', 'European'] },
    { iso: 'RUB', name: 'Российский рубль', symbol: '₽', precision: 2, flag: ['RUB', 'Russia', 'Russian'] },
    { iso: 'GBP', name: 'Фунт стерлингов', symbol: '£', precision: 2, flag: ['GBP', 'United Kingdom', 'UK', 'Britain', 'British'] },
    { iso: 'CHF', name: 'Швейцарский франк', symbol: 'CHF', precision: 2, flag: ['CHF', 'Switzerland', 'Swiss'] },
    { iso: 'JPY', name: 'Японская иена', symbol: '¥', precision: 0, flag: ['JPY', 'Japan', 'Japanese'] },
    { iso: 'CNY', name: 'Китайский юань', symbol: '¥', precision: 2, flag: ['CNY', 'China', 'Chinese'] },
    { iso: 'KZT', name: 'Казахстанский тенге', symbol: '₸', precision: 2, flag: ['KZT', 'Kazakhstan', 'Kazakh'] },
    { iso: 'GEL', name: 'Грузинский лари', symbol: '₾', precision: 2, flag: ['GEL', 'Georgia', 'Georgian'] },
    { iso: 'AMD', name: 'Армянский драм', symbol: '֏', precision: 2, flag: ['AMD', 'Armenia', 'Armenian'] },
    { iso: 'AZN', name: 'Азербайджанский манат', symbol: '₼', precision: 2, flag: ['AZN', 'Azerbaijan', 'Azerbaijani'] },
    { iso: 'BYN', name: 'Белорусский рубль', symbol: 'Br', precision: 2, flag: ['BYN', 'Belarus', 'Belarusian'] },
    { iso: 'UAH', name: 'Украинская гривна', symbol: '₴', precision: 2, flag: ['UAH', 'Ukraine', 'Ukrainian'] },
    { iso: 'UZS', name: 'Узбекский сум', symbol: 'сўм', precision: 2, flag: ['UZS', 'Uzbekistan', 'Uzbek'] },
    { iso: 'KGS', name: 'Киргизский сом', symbol: 'сом', precision: 2, flag: ['KGS', 'Kyrgyzstan', 'Kyrgyz'] },
    { iso: 'TRY', name: 'Турецкая лира', symbol: '₺', precision: 2, flag: ['TRY', 'Turkey', 'Turkish', 'Türkiye'] },
    { iso: 'AED', name: 'Дирхам ОАЭ', symbol: 'AED', precision: 2, flag: ['AED', 'UAE', 'Emirates'] },
    { iso: 'ILS', name: 'Израильский шекель', symbol: '₪', precision: 2, flag: ['ILS', 'Israel', 'Israeli'] },
    { iso: 'THB', name: 'Тайский бат', symbol: '฿', precision: 2, flag: ['THB', 'Thailand', 'Thai'] },
    { iso: 'VND', name: 'Вьетнамский донг', symbol: '₫', precision: 0, flag: ['VND', 'Vietnam', 'Vietnamese'] },
    { iso: 'IDR', name: 'Индонезийская рупия', symbol: 'Rp', precision: 2, flag: ['IDR', 'Indonesia', 'Indonesian'] },
    { iso: 'INR', name: 'Индийская рупия', symbol: '₹', precision: 2, flag: ['INR', 'India', 'Indian'] },
    { iso: 'PLN', name: 'Польский злотый', symbol: 'zł', precision: 2, flag: ['PLN', 'Poland', 'Polish'] },
    { iso: 'CZK', name: 'Чешская крона', symbol: 'Kč', precision: 2, flag: ['CZK', 'Czech', 'Czechia'] },
    { iso: 'HUF', name: 'Венгерский форинт', symbol: 'Ft', precision: 2, flag: ['HUF', 'Hungary', 'Hungarian'] },
    { iso: 'RSD', name: 'Сербский динар', symbol: 'din.', precision: 2, flag: ['RSD', 'Serbia', 'Serbian'] },
    { iso: 'BAM', name: 'Конвертируемая марка', symbol: 'KM', precision: 2, flag: ['BAM', 'Bosnia', 'Bosnian'] },
    { iso: 'ALL', name: 'Албанский лек', symbol: 'L', precision: 2, flag: ['ALL', 'Albania', 'Albanian'] },
    { iso: 'HRK', name: 'Хорватская куна', symbol: 'kn', precision: 2, flag: ['HRK', 'Croatia', 'Croatian'] },
    { iso: 'CAD', name: 'Канадский доллар', symbol: 'C$', precision: 2, flag: ['CAD', 'Canada', 'Canadian'] },
    { iso: 'AUD', name: 'Австралийский доллар', symbol: 'A$', precision: 2, flag: ['AUD', 'Australia', 'Australian'] },
    { iso: 'MXN', name: 'Мексиканское песо', symbol: '$', precision: 2, flag: ['MXN', 'Mexico', 'Mexican'] },
    { iso: 'BRL', name: 'Бразильский реал', symbol: 'R$', precision: 2, flag: ['BRL', 'Brazil', 'Brazilian'] },
    { iso: 'ARS', name: 'Аргентинское песо', symbol: '$', precision: 2, flag: ['ARS', 'Argentina', 'Argentine'] },
    { iso: 'CLP', name: 'Чилийское песо', symbol: '$', precision: 0, flag: ['CLP', 'Chile', 'Chilean'] },
    { iso: 'KES', name: 'Кенийский шиллинг', symbol: 'KSh', precision: 2, flag: ['KES', 'Kenya', 'Kenyan'] },
    { iso: 'TZS', name: 'Танзанийский шиллинг', symbol: 'TSh', precision: 2, flag: ['TZS', 'Tanzania', 'Tanzanian'] },
    { iso: 'USDT', name: 'Tether', symbol: '₮', precision: 2, flag: ['USDT', 'Tether'] },
    { iso: 'USDC', name: 'USD Coin', symbol: 'USDC', precision: 2, flag: ['USDC'] },
    { iso: 'BTC', name: 'Биткоин', symbol: '₿', precision: 8, flag: ['BTC', 'Bitcoin'] },
    { iso: 'ETH', name: 'Эфир', symbol: 'Ξ', precision: 8, flag: ['ETH', 'Ethereum', 'Ether'] },
  ];

  // График истории курса (см. curRateChartHtml/wireCurChart ниже) — состояние
  // перетаскивания диапазона живёт здесь, а не в замыкании одного вызова
  // wireCurChart(): document-level mousemove/mouseup вешаются ОДИН раз на всю
  // жизнь SPA (см. curChartDragWired, тот же приём, что currencyPickerOutsideClickWired
  // у пикера валюты эквивалента), а не заново на каждый renderCurDetail().
  var curChartDrag = null;       // null — не тащим; иначе {svg, selection, asc, startX}
  var curChartDragWired = false;

  function curPairMatchesQuery(p, q) {
    if (!q) return true;
    var hay = [p.symbol, p.base_currency.iso_code, p.base_currency.name,
               p.quote_currency.iso_code, p.quote_currency.name].join(' ').toUpperCase();
    return hay.indexOf(q) >= 0;
  }

  // Сервер отдаёт rate как numeric(24,10)::text — всегда 10 знаков после
  // запятой, включая хвостовые нули ("1.2000000000" для введённого вручную
  // "1.2"), это правильно для точности хранения, но не для показа. Здесь —
  // округление ТОЛЬКО для отображения, до собственной precision пары (тот
  // же приём, что AdapterUtils.getFormat(precision) на Android); само
  // значение на сервер уходит по-прежнему строкой без такого округления
  // (см. wireCurEvents, #cur-save-rate-btn).
  function fmtRate(rateStr, precision) {
    if (!rateStr) return '';
    var n = parseFloat(rateStr);
    if (isNaN(n)) return rateStr;
    return groupThousands(n.toFixed(precision));
  }

  // "+2.34%"/"−1.10%" (см. groupThousands про неразрывный минус) — тот же
  // расчёт, что Android CurrencyPairListAdapter (изменение к курсу ПЕРЕД
  // последним, не за произвольный период).
  function curDeltaHtml(latestStr, prevStr) {
    if (!prevStr) return '';
    var latest = parseFloat(latestStr), prev = parseFloat(prevStr);
    if (!prev) return '';
    var pct = (latest - prev) / prev * 100;
    var cls = pct >= 0 ? 'cur-delta-up' : 'cur-delta-down';
    var sign = pct >= 0 ? '+' : '−';
    return '<span class="' + cls + '">' + sign + Math.abs(pct).toFixed(2) + '%</span>';
  }

  function curPairRowHtml(p) {
    var flags = categoryIconHtml(p.base_currency.icon_sha256, 'wallet-currency-flag') +
                categoryIconHtml(p.quote_currency.icon_sha256, 'wallet-currency-flag');
    var latestHtml = p.latest_rate === ''
      ? '<span class="sub-id">нет курса</span>'
      : fmtRate(p.latest_rate, p.precision) + ' <span class="sub-id">' + escapeHtml(formatDate(p.latest_date)) + '</span>';
    var actionsHtml = p.is_own
      ? '<button type="button" class="btn-force-logout" data-cur-delete-pair="' + escapeHtml(p.uuid) +
        '" data-symbol="' + escapeHtml(p.symbol) + '">Удалить</button>'
      : '<span class="sub-id">общая</span>';
    return (
      '<tr data-cur-open="' + escapeHtml(p.uuid) + '">' +
      '<td>' + flags + ' <strong>' + escapeHtml(p.symbol) + '</strong></td>' +
      '<td>' + latestHtml + '</td>' +
      '<td>' + curDeltaHtml(p.latest_rate, p.prev_rate) + '</td>' +
      '<td>' + actionsHtml + '</td>' +
      '</tr>'
    );
  }

  function renderCurRows() {
    var tbody = document.getElementById('cur-rows');
    if (!tbody || !curPairs) return;
    var q = curQuery.trim().toUpperCase();
    var filtered = curPairs.filter(function (p) { return curPairMatchesQuery(p, q); });
    tbody.innerHTML = filtered.length
      ? filtered.map(curPairRowHtml).join('')
      : '<tr><td colspan="4" class="wallet-empty">' +
        (curPairs.length ? 'Ничего не найдено.' : 'Пар пока нет — добавьте первую выше.') + '</td></tr>';
  }

  // Флаговый пикер валюты для формы "Добавить пару" (по прямому запросу,
  // 2026-09-11 — "добавь иконки валютных пар, флаги стран") — та же
  // разметка/CSS-классы, что и у пикера валюты эквивалента (#eq-currency,
  // см. currencyRowHtml/wireCurrencyPicker выше — обычный <select> не умеет
  // иконку внутри <option> ни в одном браузере), но НЕ тот же синглтон:
  // здесь нужно два НЕЗАВИСИМЫХ инстанса разом (база/квота), поэтому
  // параметризовано kind'ом, а не завязано на фиксированные id.
  //
  // #cur-base-select/#cur-quote-select остаются, как и были, скрытыми
  // input'ами — единственным источником истины для #cur-create-pair-btn
  // (см. wireCurEvents) — сам обработчик создания пары не изменился.
  function curPairCurrencyPickerHtml(kind, selectedUuid) {
    return pillPickerHtml('cur-' + kind + '-select', currencyPillItems(currencyDirectory, 'uuid'), selectedUuid,
      { placeholder: 'Выбрать…', ariaLabel: kind === 'base' ? 'Базовая валюта' : 'Котируемая валюта' });
  }

  function curAddFormHtml() {
    if (!curAddFormOpen) return '';
    return (
      '<div class="cur-add-form">' +
      curPairCurrencyPickerHtml('base', curBaseUuid) +
      curPairCurrencyPickerHtml('quote', curQuoteUuid) +
      '<input type="number" id="cur-precision-input" min="0" max="10" value="5" title="Знаков после запятой">' +
      '<button type="button" class="btn" id="cur-create-pair-btn">Создать</button>' +
      '<button type="button" class="btn btn-secondary" id="cur-cancel-add-btn">Отмена</button>' +
      '</div>'
    );
  }

  // --- справочник валют на "Курсах валют" (currency-ui-tweaks) ------------
  // Запись — REST wallet-api /api/currencies* (createCurrency/updateCurrency/
  // deleteCurrency, см. его openapi.yaml), чтение — тот же
  // GET /api/reports/currencies, что у пикеров эквивалента. Кнопки записи —
  // только у своей валюты (is_own === true: нет поля — старый wallet-report —
  // значит общая, D6) и не в режиме "Посмотреть как клиент" (D5): REST
  // wallet-api пишет в леджер вошедшего, а не просматриваемого.
  function curCurrencyRowHtml(c) {
    var actionsHtml = '<span class="sub-id">общая</span>';
    if (c.is_own === true) {
      actionsHtml = viewAsUser ? '' :
        '<button type="button" class="link-btn" data-cur-edit-currency="' + escapeHtml(c.uuid) + '">Изменить</button> ' +
        '<button type="button" class="link-btn access-danger" data-cur-delete-currency="' + escapeHtml(c.uuid) + '" ' +
        'data-iso="' + escapeHtml(c.iso_code) + '">Удалить</button>';
    }
    var precision = c.precision === undefined || c.precision === null ? '' : String(c.precision);
    return (
      '<tr>' +
      '<td><span class="cur-currency-name">' + categoryIconHtml(c.icon_sha256, 'wallet-currency-flag') +
      '<strong>' + escapeHtml(c.iso_code) + '</strong> <span class="sub-id">' + escapeHtml(c.name) + '</span></span></td>' +
      '<td>' + escapeHtml(c.symbol || '') + '</td>' +
      '<td>' + escapeHtml(precision) + '</td>' +
      '<td>' + (c.show_in_equivalent !== false ? 'да' : 'нет') + '</td>' +
      '<td class="cur-currency-actions">' + actionsHtml + '</td>' +
      '</tr>'
    );
  }

  // --- пикер иконки формы валюты (currency-form-ux, D5) --------------------
  // Кнопка + поле "Поиск флага" + сетка. При вводе в поиск перерисовывается
  // только сетка (#cur-icon-grid), поле остаётся тем же узлом и не теряет
  // фокус; выбор иконки перерисовывает пикер целиком, но не поля формы.
  function curIconGridHtml() {
    var f = curCurrencyForm;
    if (curFlagIconsError) return '<p class="err">Не удалось загрузить иконки: ' + escapeHtml(curFlagIconsError) + '</p>';
    if (curFlagIcons === null) return '<p class="sub">Загрузка…</p>';
    if (!curFlagIcons.length) return '<p class="wallet-empty">Иконок-флагов нет.</p>';
    var q = curIconQuery.trim().toLowerCase();
    var shown = curFlagIcons.filter(function (i) { return !q || String(i.name).toLowerCase().indexOf(q) >= 0; });
    if (!shown.length) return '<p class="wallet-empty">Ничего не найдено.</p>';
    return shown.map(function (i) {
      return '<button type="button" class="cur-icon-cell' + (i.uuid === f.icon_uuid ? ' active' : '') + '" ' +
        'data-cur-pick-icon="' + escapeHtml(i.uuid) + '" data-sha256="' + escapeHtml(i.sha256) + '" ' +
        'title="' + escapeHtml(i.name) + '">' + categoryIconHtml(i.sha256, 'cur-icon-flag') +
        '<span class="cur-icon-caption">' + escapeHtml(i.name) + '</span></button>';
    }).join('');
  }

  function curSelectedIconName() {
    var f = curCurrencyForm;
    var icon = (curFlagIcons || []).filter(function (i) { return i.uuid === f.icon_uuid; })[0];
    return icon ? icon.name : '';
  }

  function curCurrencyIconPickerHtml() {
    var f = curCurrencyForm;
    var name = curSelectedIconName();
    var buttonHtml = f.icon_sha256
      ? categoryIconHtml(f.icon_sha256, 'currency-picker-row-flag') +
        '<span>' + escapeHtml(name || 'Выбрана') + '</span><span class="sub-id">Сменить…</span>'
      : '<span class="currency-picker-row-flag"></span><span class="sub-id">Выбрать…</span>';
    var panelHtml = '';
    if (curCurrencyIconPickerOpen) {
      panelHtml =
        '<input type="search" id="cur-icon-search" class="cur-icon-search" placeholder="Поиск флага" ' +
        'value="' + escapeHtml(curIconQuery) + '" autocomplete="off">' +
        '<div class="cur-icon-grid" id="cur-icon-grid">' + curIconGridHtml() + '</div>';
    }
    return (
      '<button type="button" class="currency-picker-btn' + (f.errors.icon ? ' invalid' : '') + '" id="cur-currency-icon-btn">' +
      buttonHtml + '</button>' +
      curFieldErrorHtml('icon') +
      panelHtml
    );
  }

  function renderCurCurrencyIconPicker() {
    var el = document.getElementById('cur-currency-icon-picker');
    if (el && curCurrencyForm) el.innerHTML = curCurrencyIconPickerHtml();
    renderCurIsoFlag();
  }

  function renderCurIconGrid() {
    var el = document.getElementById('cur-icon-grid');
    if (el && curCurrencyForm) el.innerHTML = curIconGridHtml();
  }

  // Превью флага слева в поле "ISO-код" (D7) — то же, что выбрано в пикере.
  function renderCurIsoFlag() {
    var el = document.getElementById('cur-iso-flag');
    if (el && curCurrencyForm) el.innerHTML = categoryIconHtml(curCurrencyForm.icon_sha256, 'cur-iso-flag-img');
  }

  // Иконки — через fetchReport('icons') при каждом открытии формы: обычно
  // уже в reportsCache (их грузит вкладка "Иконки" при входе в "Отчёты"),
  // тогда без нового запроса. Пресет мог примениться раньше, чем пришли
  // иконки, — тогда флаг подбирается здесь (D4).
  function loadCurFlagIcons() {
    curFlagIcons = null;
    curFlagIconsError = '';
    fetchReport('icons', {})
      .then(function (data) {
        if (!data) return; // 401 — renderLogin() уже вызван
        curFlagIcons = data.user.concat(data.common).filter(function (i) { return String(i.icon_type) === '1'; });
        if (curCurrencyForm && curCurrencyForm.presetIso) {
          curApplyPresetFlag(curPresetByIso(curCurrencyForm.presetIso));
        }
        renderCurCurrencyIconPicker();
      })
      .catch(function (err) {
        curFlagIconsError = err.message;
        renderCurCurrencyIconPicker();
      });
  }

  // --- каталог и автозаполнение (currency-form-ux, D3/D4) -------------------
  function curPresetByIso(iso) {
    var key = String(iso || '').trim().toUpperCase();
    if (!key) return null;
    return CURRENCY_PRESETS.filter(function (p) { return p.iso === key; })[0] || null;
  }

  function curPresetByName(name) {
    var key = String(name || '').trim().toLowerCase();
    if (!key) return null;
    return CURRENCY_PRESETS.filter(function (p) { return p.name.toLowerCase() === key; })[0] || null;
  }

  // Пресеты, которых ещё нет в справочнике, — для подсказок datalist.
  function curAvailablePresets() {
    var have = {};
    currencyDirectory.forEach(function (c) { have[String(c.iso_code).toUpperCase()] = true; });
    return CURRENCY_PRESETS.filter(function (p) { return !have[p.iso]; });
  }

  // Иконка-флаг под подсказки пресета (preset.flag) или null (D4). Имена
  // флагов заданы людьми и не единообразны: "Flag GEL", "Flag Euro",
  // "Bosnian flag", "Croatian flag" (seed.json телефона). Сравнение — по
  // словам целиком, без учёта регистра, а не подстрокой: короткие коды
  // давали бы ложные совпадения ("ALL" в "Small", "RUB" в "Rubble").
  // Подсказка из нескольких слов ("United States") ищется как подряд идущие
  // слова имени. Приоритет — порядок подсказок (ISO-код первым), а не
  // порядок иконок: "Flag USD" побеждает "American flag".
  function curFlagNameWords(name) {
    return String(name || '').toLowerCase().split(/[\s_\-.,()]+/).filter(Boolean);
  }

  function curFindPresetFlag(preset, icons) {
    var named = icons.map(function (i) { return { icon: i, text: ' ' + curFlagNameWords(i.name).join(' ') + ' ' }; });
    for (var h = 0; h < preset.flag.length; h++) {
      var hint = ' ' + curFlagNameWords(preset.flag[h]).join(' ') + ' ';
      if (hint === '  ') continue;
      for (var k = 0; k < named.length; k++) {
        if (named[k].text.indexOf(hint) >= 0) return named[k].icon;
      }
    }
    return null;
  }

  // Флаг из пресета ставится, только если иконка не выбрана или выбрана
  // прошлым пресетом (auto.icon): выбранное руками не перетираем.
  function curApplyPresetFlag(preset) {
    var f = curCurrencyForm;
    if (!preset || !f || !curFlagIcons) return;
    if (f.icon_uuid && !f.auto.icon) return;
    var icon = curFindPresetFlag(preset, curFlagIcons);
    if (!icon) return;
    f.icon_uuid = icon.uuid;
    f.icon_sha256 = icon.sha256;
    f.auto.icon = true;
    f.errors.icon = '';
    if (!curIconQuery) curCurrencyIconPickerOpen = false; // флаг нашёлся — сетка больше не нужна
  }

  // Применение пресета к новой валюте: заполняются только пустые поля и
  // поля, заполненные прошлым пресетом (f.auto); значения в DOM и в
  // curCurrencyForm обновляются вместе. source — поле, которое вызвало
  // совпадение ('iso_code' или 'name'): его не трогаем, пользователь его
  // только что набрал.
  function curApplyPreset(preset, source) {
    var f = curCurrencyForm;
    if (!f || f.uuid || !preset) return;
    f.presetIso = preset.iso;
    var values = { iso_code: preset.iso, name: preset.name, symbol: preset.symbol, precision: String(preset.precision) };
    var ids = { iso_code: 'cur-currency-iso', name: 'cur-currency-name', symbol: 'cur-currency-symbol', precision: 'cur-currency-precision' };
    Object.keys(values).forEach(function (k) {
      if (k === source) return;
      var el = document.getElementById(ids[k]);
      var current = el ? el.value : f[k];
      // Точность новой формы — дефолт "2", не ввод пользователя: считаем её
      // заполненной каталогом с самого начала (openCurCurrencyForm).
      if (current.trim() && !f.auto[k]) return;
      f[k] = values[k];
      f.auto[k] = true;
      if (el) el.value = values[k];
      if (f.errors[k]) { f.errors[k] = ''; curRenderFieldError(k); }
    });
    curApplyPresetFlag(preset);
    curUpdateSymbolPlaceholder();
    renderCurCurrencyIconPicker();
  }

  function curDatalistHtml() {
    var presets = curAvailablePresets();
    return (
      '<datalist id="cur-preset-iso">' + presets.map(function (p) {
        return '<option value="' + escapeHtml(p.iso) + '">' + escapeHtml(p.name) + '</option>';
      }).join('') + '</datalist>' +
      '<datalist id="cur-preset-name">' + presets.map(function (p) {
        return '<option value="' + escapeHtml(p.name) + '">' + escapeHtml(p.iso) + '</option>';
      }).join('') + '</datalist>'
    );
  }

  // --- окно формы валюты (currency-form-ux, D2/D6/D7) -----------------------
  var CUR_FIELD_IDS = { name: 'cur-currency-name', iso_code: 'cur-currency-iso' };

  function curFieldErrorHtml(key) {
    var msg = curCurrencyForm && curCurrencyForm.errors[key];
    // <span>, не <p>: ошибка поля лежит внутри <label class="cur-field">.
    return '<span class="cur-field-error" id="cur-err-' + key + '"' + (msg ? '' : ' hidden') + '>' + escapeHtml(msg || '') + '</span>';
  }

  // Точечное обновление ошибки одного поля — без перерисовки формы, чтобы
  // не сбивать фокус и курсор при вводе.
  function curRenderFieldError(key) {
    var f = curCurrencyForm;
    if (!f) return;
    var msg = f.errors[key] || '';
    var errEl = document.getElementById('cur-err-' + key);
    if (errEl) { errEl.textContent = msg; errEl.hidden = !msg; }
    var input = CUR_FIELD_IDS[key] && document.getElementById(CUR_FIELD_IDS[key]);
    if (input) input.classList.toggle('invalid', !!msg);
    if (key === 'icon') {
      var btn = document.getElementById('cur-currency-icon-btn');
      if (btn) btn.classList.toggle('invalid', !!msg);
    }
    if (key === 'form') {
      var formErr = document.getElementById('cur-form-error');
      if (formErr) { formErr.textContent = msg; formErr.hidden = !msg; }
    }
  }

  function curUpdateSymbolPlaceholder() {
    var iso = document.getElementById('cur-currency-iso');
    var sym = document.getElementById('cur-currency-symbol');
    if (iso && sym) sym.placeholder = iso.value.trim() || 'Как ISO-код';
  }

  function curCurrencyFormHtml() {
    var f = curCurrencyForm;
    var isNew = !f.uuid;
    function field(key, label, id, type, value, extra, prefixHtml) {
      var msg = key && f.errors[key];
      return '<label class="cur-field"><span>' + label + '</span>' +
        (prefixHtml ? '<span class="cur-input-with-flag">' + prefixHtml : '') +
        '<input type="' + type + '" id="' + id + '" value="' + escapeHtml(value) + '"' +
        (msg ? ' class="invalid"' : '') + (extra || '') + '>' +
        (prefixHtml ? '</span>' : '') +
        (key ? curFieldErrorHtml(key) : '') + '</label>';
    }
    return (
      '<form class="cur-dialog-body" method="dialog" novalidate>' +
      '<h2 class="cur-dialog-title">' + (isNew ? 'Новая валюта' : 'Валюта ' + escapeHtml(f.iso_code)) + '</h2>' +
      (isNew ? curDatalistHtml() : '') +
      '<div class="cur-currency-form">' +
      field('iso_code', 'ISO-код', 'cur-currency-iso', 'text', f.iso_code,
        ' maxlength="8" autocapitalize="characters" autocomplete="off" spellcheck="false"' +
        (isNew ? ' list="cur-preset-iso" placeholder="Например GEL"' : ''),
        '<span class="cur-iso-flag" id="cur-iso-flag">' + categoryIconHtml(f.icon_sha256, 'cur-iso-flag-img') + '</span>') +
      field('name', 'Название', 'cur-currency-name', 'text', f.name,
        ' autocomplete="off"' + (isNew ? ' list="cur-preset-name" placeholder="Например Грузинский лари"' : '')) +
      field(null, 'Символ', 'cur-currency-symbol', 'text', f.symbol,
        ' autocomplete="off" placeholder="' + escapeHtml(f.iso_code || 'Как ISO-код') + '"') +
      field(null, 'Точность (знаков после запятой)', 'cur-currency-precision', 'number', f.precision,
        ' min="0" max="8" placeholder="2"') +
      '<div class="cur-field cur-field-wide"><span>Иконка</span>' +
      '<div id="cur-currency-icon-picker">' + curCurrencyIconPickerHtml() + '</div></div>' +
      '<label class="cur-check"><input type="checkbox" id="cur-currency-eq"' + (f.show_in_equivalent ? ' checked' : '') + '> ' +
      'Показывать в эквиваленте</label>' +
      '<p class="err cur-form-error" id="cur-form-error"' + (f.errors.form ? '' : ' hidden') + '>' + escapeHtml(f.errors.form || '') + '</p>' +
      '<div class="cur-currency-form-buttons">' +
      '<button type="button" class="btn" id="cur-save-currency-btn">Сохранить</button>' +
      '<button type="button" class="btn btn-secondary" id="cur-cancel-currency-btn">Отмена</button>' +
      '</div>' +
      '</div>' +
      '</form>'
    );
  }

  function curDialogEl() {
    return document.getElementById('cur-currency-dialog');
  }

  function renderCurCurrencyDialog() {
    var dlg = curDialogEl();
    if (!dlg || !curCurrencyForm) return;
    dlg.innerHTML = curCurrencyFormHtml();
  }

  // Закрытие окна — единственный путь сброса формы: "Отмена", Esc (cancel),
  // клик по затемнению, успешное сохранение, уход с вкладки (D2).
  function closeCurCurrencyDialog() {
    curCurrencyForm = null;
    curCurrencyIconPickerOpen = false;
    curIconQuery = '';
    var dlg = curDialogEl();
    if (!dlg) return;
    if (dlg.open) dlg.close();
    dlg.innerHTML = '';
  }

  function curCurrenciesHtml() {
    if (!currencyDirectory.length) return '<p class="sub">Справочник валют недоступен.</p>';
    return (
      (curCurrenciesError ? '<p class="err">' + escapeHtml(curCurrenciesError) + '</p>' : '') +
      '<div class="users-table-wrap cur-currencies-wrap">' +
      '<table class="users" id="cur-currencies-table">' +
      '<thead><tr><th class="no-sort">Валюта</th><th class="no-sort">Символ</th><th class="no-sort">Точность</th>' +
      '<th class="no-sort">В эквиваленте</th><th class="no-sort">Действия</th></tr></thead>' +
      '<tbody>' + currencyDirectory.map(curCurrencyRowHtml).join('') + '</tbody>' +
      '</table></div>'
    );
  }

  // Писать в справочник можно, если это не режим "Посмотреть как клиент"
  // (currency-ui-tweaks D5) и wallet-report отдаёт is_own (D6).
  function curCanWriteCurrencies() {
    return !viewAsUser && currencyDirectory.some(function (c) { return typeof c.is_own === 'boolean'; });
  }

  // Только блок валют (#cur-currencies) — без пересоздания всего #cur-root:
  // зовётся и из loadCurrencies, когда справочник пришёл после открытия
  // вкладки. Кнопка "Добавить валюту" зависит от справочника (is_own) —
  // обновляется тут же.
  function renderCurCurrencies() {
    var el = document.getElementById('cur-currencies');
    if (!el) return;
    el.innerHTML = curCurrenciesHtml();
    var btn = document.getElementById('cur-add-currency-btn');
    if (btn) btn.hidden = !curCanWriteCurrencies();
  }

  // Тексты 409 записи валюты (currency-ui-tweaks D4) — те же, что у формы
  // валюты на телефоне; иначе — текст ошибки сервера.
  function currencyErrorText(err) {
    var b = err && err.body;
    if (b && b.error === 'duplicate' && b.field === 'iso_code') return 'Валюта с таким кодом уже есть';
    if (b && b.error === 'duplicate' && b.field === 'name') return 'Валюта с таким названием уже есть';
    if (b && b.error === 'currency_in_pair') return 'Код используется в валютной паре';
    if (b && b.error === 'currency_in_use') return 'Валюта используется кошельком или валютной парой — сначала уберите её оттуда';
    return err.message;
  }

  // После записи — перезапрос справочника (D3) и перерисовка списка целиком:
  // таблица валют, флаговые пикеры "Добавить пару" (loadCurrencies сам
  // перерисует пикеры эквивалента).
  function afterCurrencyWrite() {
    reloadCurrencyDirectory().then(function () {
      if (!curDetailPairUuid) renderCurList();
    });
  }

  function openCurCurrencyForm(c) {
    var errors = { name: '', iso_code: '', icon: '', form: '' };
    curCurrencyForm = c
      ? { uuid: c.uuid, name: c.name, iso_code: c.iso_code, symbol: c.symbol || '',
          precision: c.precision === undefined || c.precision === null ? '' : String(c.precision),
          icon_uuid: c.icon_uuid || '', icon_sha256: c.icon_sha256 || '',
          show_in_equivalent: c.show_in_equivalent !== false, auto: {}, errors: errors }
      // Новая: точность "2" (D7) и помечена как заполненная каталогом —
      // пресет с другой точностью (BTC — 8) её заменит. Без флага
      // «В эквиваленте», кроме самой первой в справочнике
      // (openspec currency-eq-default-off; то же правило, что форма на телефоне).
      : { uuid: null, name: '', iso_code: '', symbol: '', precision: '2', icon_uuid: '', icon_sha256: '',
          show_in_equivalent: !currencyDirectory.length, auto: { precision: true }, errors: errors };
    curCurrencyIconPickerOpen = !c; // у новой иконки нет — сетку сразу видно
    curIconQuery = '';
    curCurrenciesError = '';
    renderCurCurrencyDialog();
    var dlg = curDialogEl();
    if (dlg && !dlg.open) dlg.showModal();
    var first = document.getElementById(c ? 'cur-currency-name' : 'cur-currency-iso');
    if (first) first.focus();
    loadCurFlagIcons();
  }

  // --- вкладка «Маршруты пересчёта» ----------------------------------------

  function curCurrencyByUuid(uuid) {
    return currencyDirectory.filter(function (c) { return c.uuid === uuid; })[0];
  }

  // «BTC → EUR → RUB» по path элемента GET /api/currency-routes.
  function curRouteLabel(route) {
    return route.path.map(function (c) { return c.iso_code; }).join(' → ');
  }

  function curRouteRowHtml(r) {
    var flags = r.path.map(function (c) {
      var dir = curCurrencyByUuid(c.uuid);
      return categoryIconHtml(dir ? dir.icon_sha256 : '', 'wallet-currency-flag');
    }).join('');
    var steps = r.steps.map(function (s) {
      return escapeHtml(s.symbol) + (s.is_reverse ? ' <span class="sub-id">(обр.)</span>' : '');
    }).join(' · ');
    return (
      '<tr>' +
      '<td>' + flags + ' <strong>' + escapeHtml(curRouteLabel(r)) + '</strong></td>' +
      '<td>' + steps + '</td>' +
      '<td><button type="button" class="btn-force-logout" data-cur-delete-route data-from="' + escapeHtml(r.from.uuid) +
      '" data-to="' + escapeHtml(r.to.uuid) + '" data-label="' + escapeHtml(curRouteLabel(r)) + '">Удалить</button></td>' +
      '</tr>'
    );
  }

  // Индексированный флаговый пикер пути: та же разметка, что у «Добавить пару»
  // (curPairCurrencyPickerHtml), но состояние — элемент curRoutePath[index].
  function curRoutePickerHtml(index) {
    var last = curRoutePath.length - 1;
    var title = index === 0 ? 'Из' : (index === last ? 'В' : 'Через');
    return (
      '<div class="cur-route-step"><span class="sub-id">' + title + '</span>' +
      pillPickerHtml('cur-route-' + index, currencyPillItems(currencyDirectory, 'uuid'), curRoutePath[index],
        { placeholder: 'Выбрать…', ariaLabel: title }) +
      '</div>'
    );
  }

  function curRouteFormHtml() {
    if (!curRouteFormOpen) return '';
    var pickers = curRoutePath.map(function (_, i) { return curRoutePickerHtml(i); }).join('');
    var midBtn = curRoutePath.length < 4
      ? '<button type="button" class="btn btn-secondary" id="cur-route-add-mid-btn">Ещё промежуточная</button>'
      : '<button type="button" class="btn btn-secondary" id="cur-route-remove-mid-btn">Убрать</button>';
    return (
      '<div class="cur-add-form cur-route-form">' + pickers + midBtn +
      '<button type="button" class="btn" id="cur-create-route-btn">Создать</button>' +
      '</div>' +
      (curRouteFormError ? '<p class="err" id="cur-route-form-error">' + escapeHtml(curRouteFormError) + '</p>' : '')
    );
  }

  function curRoutesHtml() {
    if (curRoutesError) return reportsErrorHtml(curRoutesError);
    if (!curRoutes) return '<p class="sub">Загрузка…</p>';
    var rows = curRoutes.length
      ? curRoutes.map(curRouteRowHtml).join('')
      : '<tr><td colspan="3" class="wallet-empty">Маршрутов пока нет. Если прямой пары нет, ' +
        'курс считается через USD — при наличии пар к USD.</td></tr>';
    return (
      (curRouteListError ? '<p class="err" id="cur-route-list-error">' + escapeHtml(curRouteListError) + '</p>' : '') +
      curRouteFormHtml() +
      '<div class="users-table-wrap">' +
      '<table class="users" id="cur-routes-table">' +
      '<thead><tr><th>Маршрут</th><th>Шаги</th><th>Действия</th></tr></thead>' +
      '<tbody id="cur-route-rows">' + rows + '</tbody>' +
      '</table></div>'
    );
  }

  // Маршруты грузятся после пар: падение /api/currency-routes не ломает экран —
  // ошибка остаётся на своей вкладке (curRoutesError).
  function loadCurRoutes() {
    apiJson('/api/currency-routes', { credentials: 'include' })
      .then(function (data) {
        if (!data) return;
        curRoutes = data.routes;
        curRoutesError = '';
      })
      .catch(function (err) {
        curRoutesError = 'Не удалось загрузить маршруты: ' + err.message;
      })
      .then(function () {
        if (curTab === 'routes' && !curDetailPairUuid) renderCurList();
      });
  }

  function renderCurList() {
    var root = document.getElementById('cur-root');
    if (!root) return;
    var onPairs = curTab === 'pairs';
    var onRoutes = curTab === 'routes';
    function tabBtn(name, title) {
      return '<button type="button" class="ops-seg-btn' + (curTab === name ? ' active' : '') + '" data-cur-tab="' + name + '">' + title + '</button>';
    }
    var tabsHtml =
      '<div class="ops-seg-group cur-tabs">' +
      tabBtn('pairs', 'Валютные пары') + tabBtn('routes', 'Маршруты пересчёта') + tabBtn('currencies', 'Справочник валют') +
      '</div>';
    var actionHtml = onPairs
      ? '<button type="button" class="btn" id="cur-toggle-add-btn">' + (curAddFormOpen ? 'Скрыть форму' : 'Добавить пару') + '</button>'
      : onRoutes
        ? '<button type="button" class="btn" id="cur-toggle-route-btn">' + (curRouteFormOpen ? 'Скрыть форму' : 'Добавить маршрут') + '</button>'
        : '<button type="button" class="btn" id="cur-add-currency-btn"' + (curCanWriteCurrencies() ? '' : ' hidden') + '>Добавить валюту</button>';
    var bodyHtml = onPairs
      ? '<div class="wallet-search-row"><input type="text" id="cur-search" ' +
        'placeholder="Пара или валюта (например EUR)" value="' + escapeHtml(curQuery) + '"></div>' +
        curAddFormHtml() +
        '<div class="users-table-wrap">' +
        '<table class="users" id="cur-table">' +
        '<thead><tr><th>Пара</th><th>Последний курс</th><th>Изменение</th><th>Действия</th></tr></thead>' +
        '<tbody id="cur-rows"></tbody>' +
        '</table></div>'
      : onRoutes
        ? '<div id="cur-routes">' + curRoutesHtml() + '</div>'
        : '<div id="cur-currencies">' + curCurrenciesHtml() + '</div>';
    root.innerHTML =
      '<section class="report-section">' +
      '<div class="cur-tabs-row">' + tabsHtml + actionHtml + '</div>' +
      bodyHtml +
      '</section>';
    if (onPairs) renderCurRows();
  }

  function curRateRowHtml(r, precision) {
    var actionsHtml = r.is_own
      ? '<button type="button" class="link-btn" data-cur-edit-rate="' + escapeHtml(r.date) + '" ' +
        'data-rate="' + escapeHtml(r.rate) + '">Изменить</button> ' +
        '<button type="button" class="link-btn access-danger" data-cur-delete-rate="' +
        escapeHtml(r.date) + '">Удалить</button>'
      : '<span class="sub-id">общий</span>';
    return (
      '<tr>' +
      '<td>' + escapeHtml(formatDate(r.date)) + '</td>' +
      '<td>' + fmtRate(r.rate, precision) + '</td>' +
      '<td>' + actionsHtml + '</td>' +
      '</tr>'
    );
  }

  function curRateFormHtml() {
    if (!curRateFormOpen) return '';
    var editing = curRateFormEditDate !== null;
    var existing = editing ? (curDetailRates || []).filter(function (r) { return r.date === curRateFormEditDate; })[0] : null;
    return (
      '<div class="cur-add-form">' +
      '<input type="date" id="cur-rate-date-input" value="' + escapeHtml(curRateFormEditDate || '') + '"' +
      (editing ? ' disabled' : '') + '>' +
      '<input type="text" id="cur-rate-value-input" placeholder="Курс" ' +
      'value="' + escapeHtml(existing ? existing.rate : '') + '">' +
      '<button type="button" class="btn" id="cur-save-rate-btn">Сохранить</button>' +
      '<button type="button" class="btn btn-secondary" id="cur-cancel-rate-btn">Отмена</button>' +
      '</div>'
    );
  }

  // --- график истории курса (по прямому запросу, 2026-09-11 — "нужен
  // график курсов по примеру андройда, возможность выбора диапазона для
  // отображения через график") -------------------------------------------
  // Android-аналог — RateChartView с двумя перетаскиваемыми "ручками"
  // поверх линии (CurrencyPairRateListActivity.rateChart) — здесь то же
  // самое одним жестом: тащишь по графику, отпускаешь — cur-rate-from/-to
  // (те же поля, что у формы "Применить" выше) выставляются на границы
  // выделения и история перезапрашивается тем же refreshCurDetailRates(),
  // каким её перезапускает сама форма дат.
  var CUR_CHART_W = 640, CUR_CHART_H = 160;

  // rates — тот же массив, что curDetailRates: сервер отдаёт DESC (см.
  // currency_pairs_repo.cpp, ORDER BY date DESC — тот же порядок, что и
  // таблица снизу), графику нужен хронологический порядок слева направо.
  function curRateChartHtml(rates, precision) {
    if (rates.length < 2) {
      return '<p class="sub">Меньше двух курсов в выбранном диапазоне — графику не по чему строить линию.</p>';
    }
    var asc = rates.slice().reverse();
    var vals = asc.map(function (r) { return parseFloat(r.rate); });
    var minV = Math.min.apply(null, vals), maxV = Math.max.apply(null, vals);
    var span = maxV - minV || 1; // все точки равны — не делить на 0, просто прямая посередине
    var padY = 10;
    var stepX = (CUR_CHART_W - 8) / (asc.length - 1);

    var points = asc.map(function (r, i) {
      var norm = (parseFloat(r.rate) - minV) / span; // 0 — минимум окна, 1 — максимум
      return {
        x: 4 + i * stepX,
        y: padY + (1 - norm) * (CUR_CHART_H - padY * 2),
        date: r.date,
        rate: r.rate,
      };
    });

    var polylinePoints = points.map(function (p) { return p.x.toFixed(1) + ',' + p.y.toFixed(1); }).join(' ');
    // Хинт при наведении — тот же wireChartCrosshair, что у столбчатых
    // графиков "Обзора"/"Динамики" (см. ниже, wireCurChart): он ищет
    // БЛИЖАЙШУЮ колонку/точку к курсору через getBoundingClientRect, так что
    // нерегулярная сетка дат (в отличие от фиксированной по месяцам/дням)
    // ему не мешает. <title> (нативная всплывашка с задержкой) больше не
    // нужен — дублировал бы значение из своего хинта.
    var circles = points
      .map(function (p) {
        return '<circle class="cur-chart-point" cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="2.5"></circle>';
      })
      .join('');

    return (
      '<div class="cur-chart-wrap">' +
      '<div class="cur-chart-plot" id="cur-chart-plot">' +
      '<svg class="cur-chart-svg" id="cur-chart-svg" viewBox="0 0 ' + CUR_CHART_W + ' ' + CUR_CHART_H +
      '" preserveAspectRatio="none">' +
      '<rect class="cur-chart-selection" id="cur-chart-selection" y="0" width="0" height="' + CUR_CHART_H + '" hidden></rect>' +
      '<polyline points="' + polylinePoints + '"></polyline>' +
      circles +
      '</svg>' +
      '</div>' +
      '<div class="cur-chart-axis">' +
      '<span>' + escapeHtml(formatDate(asc[0].date)) + '</span>' +
      '<span class="sub-id">перетащите по графику, чтобы сузить диапазон</span>' +
      '<span>' + escapeHtml(formatDate(asc[asc.length - 1].date)) + '</span>' +
      '</div>' +
      '<div class="cur-chart-minmax">мин ' + escapeHtml(fmtRate(String(minV), precision)) +
      ' · макс ' + escapeHtml(fmtRate(String(maxV), precision)) + '</div>' +
      '</div>'
    );
  }

  // document-уровневые mousemove/mouseup — синглтон на всю жизнь SPA (тот же
  // приём, что currencyPickerOutsideClickWired у пикера валюты эквивалента):
  // renderCurDetail() пересоздаёт #cur-chart-svg на каждый рендер, но эти два
  // слушателя не должны копиться при каждом открытии/обновлении "Курсов
  // валют" — читают текущее состояние из curChartDrag (null — не тащим).
  function wireCurChartDragGlobal() {
    if (curChartDragWired) return;
    curChartDragWired = true;

    document.addEventListener('mousemove', function (ev) {
      if (!curChartDrag) return;
      var rect = curChartDrag.svg.getBoundingClientRect();
      var x1 = (curChartDrag.startX - rect.left) / rect.width * CUR_CHART_W;
      var x2 = (ev.clientX - rect.left) / rect.width * CUR_CHART_W;
      var lo = Math.min(x1, x2), hi = Math.max(x1, x2);
      curChartDrag.selection.setAttribute('x', lo.toFixed(1));
      curChartDrag.selection.setAttribute('width', (hi - lo).toFixed(1));
      curChartDrag.selection.hidden = false;
    });

    document.addEventListener('mouseup', function (ev) {
      if (!curChartDrag) return;
      var drag = curChartDrag;
      curChartDrag = null;
      drag.selection.hidden = true;

      var rect = drag.svg.getBoundingClientRect();
      function xToIndex(clientX) {
        var frac = (clientX - rect.left) / rect.width;
        frac = Math.max(0, Math.min(1, frac));
        return Math.round(frac * (drag.asc.length - 1));
      }
      var i1 = xToIndex(drag.startX), i2 = xToIndex(ev.clientX);
      if (i1 === i2) return; // клик без реального перетаскивания — диапазон не трогаем
      var lo = Math.min(i1, i2), hi = Math.max(i1, i2);
      curRateFrom = drag.asc[lo].date;
      curRateTo = drag.asc[hi].date;
      refreshCurDetailRates(); // тот же путь, что и кнопка "Применить" у полей дат выше
    });
  }

  // mousedown на самом svg — пересоздаётся вместе с ним на каждый
  // renderCurDetail() (тот же приём, что у остальной разметки #cur-root),
  // в отличие от document-уровневых move/up выше (те — синглтон).
  function wireCurChart() {
    wireCurChartDragGlobal();
    var svg = document.getElementById('cur-chart-svg');
    var selection = document.getElementById('cur-chart-selection');
    if (!svg || !selection || !curDetailRates || curDetailRates.length < 2) return;
    var asc = curDetailRates.slice().reverse();

    svg.addEventListener('mousedown', function (ev) {
      var rect = svg.getBoundingClientRect();
      curChartDrag = { svg: svg, selection: selection, asc: asc, startX: ev.clientX };
      selection.setAttribute('x', ((ev.clientX - rect.left) / rect.width * CUR_CHART_W).toFixed(1));
      selection.setAttribute('width', '0');
      selection.hidden = false;
      ev.preventDefault(); // не выделять текст соседних элементов при протяжке
    });

    // Хинт с датой и значением курса под курсором — pair.precision, не 2
    // знака по умолчанию, тот же источник, что и у самих точек графика
    // (curRateChartHtml вызывается с тем же precision из renderCurDetail).
    var pair = (curPairs || []).filter(function (p) { return p.uuid === curDetailPairUuid; })[0];
    var precision = pair ? pair.precision : 2;
    wireChartCrosshair(document.getElementById('cur-chart-plot'), '.cur-chart-point', function (i) {
      var r = asc[i];
      return '<div class="month-chart-tooltip-title">' + escapeHtml(formatDate(r.date)) + '</div>' +
        '<div class="month-chart-tooltip-row"><span>Курс</span><b>' + escapeHtml(fmtRate(r.rate, precision)) + '</b></div>';
    });
  }

  function renderCurDetail() {
    var root = document.getElementById('cur-root');
    if (!root) return;
    var pair = (curPairs || []).filter(function (p) { return p.uuid === curDetailPairUuid; })[0];
    if (!pair) { curDetailPairUuid = null; renderCurRoot(); return; }

    // wallet-currency-flag-lg — тот же .cat-icon, что и в строке списка, но
    // вдвое крупнее (по прямому запросу — "значки слишком маленькие" именно
    // в заголовке открытой пары; строка списка размер не меняет).
    var flags = categoryIconHtml(pair.base_currency.icon_sha256, 'wallet-currency-flag-lg') +
                categoryIconHtml(pair.quote_currency.icon_sha256, 'wallet-currency-flag-lg');
    // .cur-controls-row — тот же класс, что у строки диапазона дат ниже
    // (flex-row с ровными отступами), а не голый <p class="sub"> (там раньше
    // и лежали number-input + 2 кнопки вперемешку с текстом — по прямому
    // запросу, "кривое окно точности").
    var precisionHtml = pair.is_own
      ? '<div class="cur-controls-row">' +
        '<input type="number" id="cur-detail-precision" min="0" max="10" value="' + pair.precision + '" ' +
        'style="width:70px" title="Знаков после запятой">' +
        '<button type="button" class="btn-chip" id="cur-save-precision-btn">Сохранить точность</button>' +
        '<button type="button" class="link-btn access-danger" id="cur-delete-pair-btn">Удалить пару</button>' +
        '</div>'
      : '<p class="sub">Общая пара — точность и удаление недоступны.</p>';

    var rows = (curDetailRates || []).map(function (r) { return curRateRowHtml(r, pair.precision); }).join('');
    var rowsHtml = curDetailRates === null
      ? '<tr><td colspan="3" class="sub">Загрузка…</td></tr>'
      : (rows || '<tr><td colspan="3" class="wallet-empty">Курсов пока нет — добавьте первый.</td></tr>');

    root.innerHTML =
      '<button type="button" class="btn btn-secondary" id="cur-back-btn">← К списку пар</button>' +
      '<section class="report-section">' +
      '<h2>' + flags + ' ' + escapeHtml(pair.symbol) + '</h2>' +
      precisionHtml +
      '<div class="cur-controls-row">' +
      '<input type="date" id="cur-rate-from" value="' + escapeHtml(curRateFrom) + '" title="С даты"> ' +
      '<input type="date" id="cur-rate-to" value="' + escapeHtml(curRateTo) + '" title="По дату"> ' +
      '<button type="button" class="btn btn-secondary" id="cur-apply-range-btn">Применить</button>' +
      '</div>' +
      (curDetailRates === null
        ? '<p class="sub">Загрузка графика…</p>'
        : curRateChartHtml(curDetailRates, pair.precision)) +
      '<button type="button" class="btn" id="cur-toggle-rate-form-btn">' +
      (curRateFormOpen ? 'Скрыть форму' : 'Добавить курс') + '</button>' +
      curRateFormHtml() +
      '<div class="users-table-wrap">' +
      '<table class="users"><thead><tr><th>Дата</th><th>Курс</th><th>Действия</th></tr></thead>' +
      '<tbody id="cur-rate-rows">' + rowsHtml + '</tbody></table></div>' +
      '</section>';

    wireCurChart();
  }

  function renderCurRoot() {
    if (curDetailPairUuid) renderCurDetail();
    else renderCurList();
  }

  function refreshCurrencyPairs() {
    var root = document.getElementById('cur-root');
    if (root) root.innerHTML = '<p class="sub">Загрузка…</p>';
    apiJson('/api/currency-pairs', { credentials: 'include' })
      .then(function (data) {
        if (!data) return; // 401 — renderLogin() уже вызван
        curPairs = data.pairs;
        renderCurRoot();
        loadCurRoutes(); // после пар; ошибка маршрутов остаётся на своей вкладке
      })
      .catch(function (err) {
        if (root) root.innerHTML = reportsErrorHtml('Не удалось загрузить валютные пары: ' + err.message);
      });
  }

  function refreshCurDetailRates() {
    curDetailRates = null;
    renderCurDetail();
    var query = [];
    if (curRateFrom) query.push('from=' + encodeURIComponent(curRateFrom));
    if (curRateTo) query.push('to=' + encodeURIComponent(curRateTo));
    var url = '/api/currency-pairs/' + encodeURIComponent(curDetailPairUuid) + '/rates' +
      (query.length ? '?' + query.join('&') : '');
    apiJson(url, { credentials: 'include' })
      .then(function (data) {
        if (!data) return;
        curDetailRates = data.rates;
        renderCurDetail();
      })
      .catch(function (err) {
        var tbody = document.getElementById('cur-rate-rows');
        if (tbody) tbody.innerHTML = '<tr><td colspan="3" class="err">' + escapeHtml(err.message) + '</td></tr>';
      });
  }

  function openCurDetail(pairUuid) {
    curDetailPairUuid = pairUuid;
    curDetailRates = null;
    curRateFormOpen = false;
    curRateFormEditDate = null;
    curRateFrom = '';
    curRateTo = '';
    renderCurDetail();
    refreshCurDetailRates();
  }

  function wireCurEvents() {
    var root = document.getElementById('cur-root');
    if (!root) return;

    // Поиск — отдельно от делегирующего click-слушателя ниже: input этого
    // элемента переживает renderCurRows() (та трогает только #cur-rows, не
    // #cur-search сам), но НЕ переживает renderCurList()/renderCurDetail()
    // (пересоздают весь #cur-root) — слушаем через делегирование на root
    // ('input' тоже всплывает), не на сам #cur-search: он может быть уже
    // другим DOM-узлом к моменту следующего renderCurList().
    root.addEventListener('input', function (ev) {
      if (ev.target.id === 'cur-search') {
        curQuery = ev.target.value;
        renderCurRows();
      }
    });

    // Выбор валюты в пилюлях (пара, маршрут): пилюля сама показывает выбор,
    // здесь только запоминаем его — на случай перерисовки списка.
    root.addEventListener('change', function (ev) {
      var id = ev.target && ev.target.id;
      if (id === 'cur-base-select') curBaseUuid = ev.target.value;
      else if (id === 'cur-quote-select') curQuoteUuid = ev.target.value;
      else if (id && id.indexOf('cur-route-') === 0 && /^\d+$/.test(id.slice(10))) {
        curRoutePath[parseInt(id.slice(10), 10)] = ev.target.value;
        curRouteFormError = '';
      }
    });

    root.addEventListener('click', function (ev) {
      var el;

      if ((el = ev.target.closest('#cur-toggle-add-btn'))) {
        curAddFormOpen = !curAddFormOpen;
        curBaseUuid = ''; curQuoteUuid = ''; // тот же дефолт, что был у пустых <option>
        renderCurList();
        return;
      }
      if (ev.target.closest('#cur-cancel-add-btn')) {
        curAddFormOpen = false;
        renderCurList();
        return;
      }
      // Вкладки "Валютные пары" / "Справочник валют" (currency-form-ux D1).
      if ((el = ev.target.closest('[data-cur-tab]'))) {
        var tab = el.getAttribute('data-cur-tab');
        if (tab !== curTab) {
          curTab = tab;
          curCurrenciesError = '';
          renderCurList();
        }
        return;
      }
      // Вкладка «Маршруты пересчёта» (currency-conversion-routes).
      if (ev.target.closest('#cur-toggle-route-btn')) {
        curRouteFormOpen = !curRouteFormOpen;
        curRoutePath = ['', '', ''];
        curRouteFormError = '';
        renderCurList();
        return;
      }
      if (ev.target.closest('#cur-route-add-mid-btn')) {
        if (curRoutePath.length < 4) curRoutePath.splice(curRoutePath.length - 1, 0, '');
        renderCurList();
        return;
      }
      if (ev.target.closest('#cur-route-remove-mid-btn')) {
        if (curRoutePath.length > 3) curRoutePath.splice(curRoutePath.length - 2, 1);
        renderCurList();
        return;
      }
      if ((el = ev.target.closest('#cur-create-route-btn'))) {
        var path = curRoutePath.slice();
        var routeError = '';
        if (path.some(function (u) { return !u; })) {
          routeError = 'Выберите все валюты маршрута';
        } else if (path.some(function (u, i) { return path.indexOf(u) !== i; })) {
          routeError = 'Валюты в маршруте не должны повторяться';
        } else {
          var routeFrom = path[0], routeTo = path[path.length - 1];
          var exists = (curRoutes || []).some(function (r) {
            return (r.from.uuid === routeFrom && r.to.uuid === routeTo) ||
                   (r.from.uuid === routeTo && r.to.uuid === routeFrom);
          });
          if (exists) routeError = 'Такой маршрут уже есть';
        }
        if (routeError) {
          curRouteFormError = routeError;
          renderCurList();
          return;
        }
        el.disabled = true;
        apiJson('/api/currency-routes', {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ currency_uuids: path }),
        })
          .then(function (created) {
            if (!created) return;
            curRouteFormOpen = false;
            curRoutePath = ['', '', ''];
            curRouteFormError = '';
            curRouteListError = '';
            loadCurRoutes();
          })
          .catch(function (err) {
            curRouteFormError = 'Не удалось создать маршрут: ' + err.message;
            renderCurList();
          });
        return;
      }
      if ((el = ev.target.closest('[data-cur-delete-route]'))) {
        var routeLabel = el.getAttribute('data-label');
        if (!window.confirm('Удалить маршрут ' + routeLabel + '? Курсы и пары не изменятся.')) return;
        el.disabled = true;
        apiJson('/api/currency-routes/' + encodeURIComponent(el.getAttribute('data-from')) + '/' +
                encodeURIComponent(el.getAttribute('data-to')), { method: 'DELETE', credentials: 'include' })
          .then(function (res) {
            if (!res) return;
            curRouteListError = '';
            loadCurRoutes();
          })
          .catch(function (err) {
            curRouteListError = 'Не удалось удалить маршрут: ' + err.message;
            renderCurList();
          });
        return;
      }
      if (ev.target.closest('#cur-add-currency-btn')) {
        openCurCurrencyForm(null);
        return;
      }
      if ((el = ev.target.closest('[data-cur-edit-currency]'))) {
        var editUuid = el.getAttribute('data-cur-edit-currency');
        var editCur = currencyDirectory.filter(function (c) { return c.uuid === editUuid; })[0];
        if (editCur) openCurCurrencyForm(editCur);
        return;
      }
      if ((el = ev.target.closest('[data-cur-delete-currency]'))) {
        var delUuid = el.getAttribute('data-cur-delete-currency');
        curCurrenciesError = '';
        if (!window.confirm('Удалить валюту ' + el.getAttribute('data-iso') + '?')) { renderCurCurrencies(); return; }
        el.disabled = true;
        apiJson('/api/currencies/' + encodeURIComponent(delUuid), { method: 'DELETE', credentials: 'include' })
          .then(function (res) {
            if (!res) { el.disabled = false; return; }
            afterCurrencyWrite();
          })
          .catch(function (err) {
            // Без alert (D6) — строкой над таблицей до следующего действия.
            curCurrenciesError = 'Не удалось удалить валюту: ' + currencyErrorText(err);
            renderCurCurrencies();
          });
        return;
      }
      if ((el = ev.target.closest('#cur-create-pair-btn'))) {
        var base = document.getElementById('cur-base-select').value;
        var quote = document.getElementById('cur-quote-select').value;
        var precision = parseInt(document.getElementById('cur-precision-input').value, 10);
        if (!base || !quote) { window.alert('Выберите обе валюты'); return; }
        if (base === quote) { window.alert('Валюты должны различаться'); return; }
        el.disabled = true;
        apiJson('/api/currency-pairs', {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ base_currency_uuid: base, quote_currency_uuid: quote,
            precision: isNaN(precision) ? 5 : precision }),
        })
          .then(function (created) {
            if (!created) return;
            curAddFormOpen = false;
            refreshCurrencyPairs();
          })
          .catch(function (err) { window.alert('Не удалось создать пару: ' + err.message); el.disabled = false; });
        return;
      }
      if ((el = ev.target.closest('[data-cur-delete-pair]'))) {
        var pairUuid = el.getAttribute('data-cur-delete-pair');
        var symbol = el.getAttribute('data-symbol');
        if (!window.confirm('Удалить пару ' + symbol + '? Вся история её курса тоже будет удалена.')) return;
        el.disabled = true;
        apiJson('/api/currency-pairs/' + encodeURIComponent(pairUuid), { method: 'DELETE', credentials: 'include' })
          .then(function (res) { if (res) refreshCurrencyPairs(); else el.disabled = false; })
          .catch(function (err) { window.alert('Не удалось удалить пару: ' + err.message); el.disabled = false; });
        return;
      }
      if ((el = ev.target.closest('[data-cur-open]'))) {
        openCurDetail(el.getAttribute('data-cur-open'));
        return;
      }
      if (ev.target.closest('#cur-back-btn')) {
        curDetailPairUuid = null;
        renderCurList();
        return;
      }
      if ((el = ev.target.closest('#cur-save-precision-btn'))) {
        var newPrecision = parseInt(document.getElementById('cur-detail-precision').value, 10);
        el.disabled = true;
        apiJson('/api/currency-pairs/' + encodeURIComponent(curDetailPairUuid), {
          method: 'PATCH',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ precision: isNaN(newPrecision) ? 5 : newPrecision }),
        })
          .then(function (updated) {
            if (!updated) return;
            curPairs = curPairs.map(function (p) { return p.uuid === updated.uuid ? updated : p; });
            renderCurDetail();
          })
          .catch(function (err) { window.alert('Не удалось изменить точность: ' + err.message); el.disabled = false; });
        return;
      }
      if (ev.target.closest('#cur-delete-pair-btn')) {
        var pair = curPairs.filter(function (p) { return p.uuid === curDetailPairUuid; })[0];
        if (!window.confirm('Удалить пару ' + (pair ? pair.symbol : '') +
            '? Вся история её курса тоже будет удалена.')) return;
        apiJson('/api/currency-pairs/' + encodeURIComponent(curDetailPairUuid),
          { method: 'DELETE', credentials: 'include' })
          .then(function (res) {
            if (!res) return;
            curDetailPairUuid = null;
            refreshCurrencyPairs();
          })
          .catch(function (err) { window.alert('Не удалось удалить пару: ' + err.message); });
        return;
      }
      if (ev.target.closest('#cur-apply-range-btn')) {
        curRateFrom = document.getElementById('cur-rate-from').value;
        curRateTo = document.getElementById('cur-rate-to').value;
        refreshCurDetailRates();
        return;
      }
      if ((el = ev.target.closest('#cur-toggle-rate-form-btn'))) {
        curRateFormOpen = !curRateFormOpen;
        curRateFormEditDate = null;
        renderCurDetail();
        return;
      }
      if (ev.target.closest('#cur-cancel-rate-btn')) {
        curRateFormOpen = false;
        curRateFormEditDate = null;
        renderCurDetail();
        return;
      }
      if ((el = ev.target.closest('[data-cur-edit-rate]'))) {
        curRateFormOpen = true;
        curRateFormEditDate = el.getAttribute('data-cur-edit-rate');
        renderCurDetail();
        return;
      }
      if ((el = ev.target.closest('[data-cur-delete-rate]'))) {
        var rateDate = el.getAttribute('data-cur-delete-rate');
        if (!window.confirm('Удалить курс на ' + rateDate + '?')) return;
        el.disabled = true;
        apiJson('/api/currency-pairs/' + encodeURIComponent(curDetailPairUuid) + '/rates/' + rateDate,
          { method: 'DELETE', credentials: 'include' })
          .then(function (res) { if (res) refreshCurDetailRates(); else el.disabled = false; })
          .catch(function (err) { window.alert('Не удалось удалить курс: ' + err.message); el.disabled = false; });
        return;
      }
      if ((el = ev.target.closest('#cur-save-rate-btn'))) {
        var date = document.getElementById('cur-rate-date-input').value;
        var rateValue = document.getElementById('cur-rate-value-input').value.trim().replace(',', '.');
        if (!date || !rateValue) { window.alert('Заполните дату и курс'); return; }
        el.disabled = true;
        apiJson('/api/currency-pairs/' + encodeURIComponent(curDetailPairUuid) + '/rates', {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ date: date, rate: rateValue }),
        })
          .then(function (res) {
            if (!res) return;
            curRateFormOpen = false;
            curRateFormEditDate = null;
            refreshCurDetailRates();
          })
          .catch(function (err) { window.alert('Не удалось сохранить курс: ' + err.message); el.disabled = false; });
        return;
      }
    });

    wireCurCurrencyDialog();
  }

  // Окно формы валюты (currency-form-ux D2) — вне #cur-root, поэтому свои
  // делегирующие слушатели на самом <dialog>; узел живёт, пока открыты
  // "Отчёты", его содержимое перерисовывает renderCurCurrencyDialog().
  function wireCurCurrencyDialog() {
    var dlg = curDialogEl();
    if (!dlg) return;

    // Esc: нативный cancel закрыл бы окно, но не сбросил бы форму.
    dlg.addEventListener('cancel', function (ev) {
      ev.preventDefault();
      closeCurCurrencyDialog();
    });

    dlg.addEventListener('input', function (ev) {
      var f = curCurrencyForm;
      var t = ev.target;
      if (!f) return;
      if (t.id === 'cur-icon-search') {
        curIconQuery = t.value;
        renderCurIconGrid();
        return;
      }
      var key = { 'cur-currency-iso': 'iso_code', 'cur-currency-name': 'name',
                  'cur-currency-symbol': 'symbol', 'cur-currency-precision': 'precision' }[t.id];
      if (!key) return;
      if (key === 'iso_code') {
        // Верхний регистр на лету (D7) с сохранением позиции курсора.
        var upper = t.value.toUpperCase();
        if (upper !== t.value) {
          var pos = t.selectionStart;
          t.value = upper;
          t.setSelectionRange(pos, pos);
        }
        curUpdateSymbolPlaceholder();
      }
      f[key] = t.value;
      delete f.auto[key]; // набрано руками — каталог это поле больше не трогает
      if (f.errors[key]) { f.errors[key] = ''; curRenderFieldError(key); }
      if (key === 'iso_code') curApplyPreset(curPresetByIso(t.value), 'iso_code');
      if (key === 'name') curApplyPreset(curPresetByName(t.value), 'name');
    });

    dlg.addEventListener('change', function (ev) {
      if (ev.target.id === 'cur-currency-eq' && curCurrencyForm) curCurrencyForm.show_in_equivalent = ev.target.checked;
    });

    // Enter в поле поиска флага не должен отправлять форму method="dialog".
    dlg.addEventListener('submit', function (ev) { ev.preventDefault(); });

    dlg.addEventListener('click', function (ev) {
      var el;
      var f = curCurrencyForm;
      // Клик по самому <dialog> (не по .cur-dialog-body) — по затемнению вокруг окна.
      if (ev.target === dlg) { closeCurCurrencyDialog(); return; }
      if (!f) return;
      if (ev.target.closest('#cur-cancel-currency-btn')) { closeCurCurrencyDialog(); return; }
      if (ev.target.closest('#cur-currency-icon-btn')) {
        curCurrencyIconPickerOpen = !curCurrencyIconPickerOpen;
        renderCurCurrencyIconPicker();
        var search = document.getElementById('cur-icon-search');
        if (search) search.focus();
        return;
      }
      if ((el = ev.target.closest('[data-cur-pick-icon]'))) {
        f.icon_uuid = el.getAttribute('data-cur-pick-icon');
        f.icon_sha256 = el.getAttribute('data-sha256');
        delete f.auto.icon; // выбран руками — пресет его не заменит
        f.errors.icon = '';
        curCurrencyIconPickerOpen = false;
        curIconQuery = '';
        renderCurCurrencyIconPicker();
        return;
      }
      if ((el = ev.target.closest('#cur-save-currency-btn'))) {
        var curName = document.getElementById('cur-currency-name').value.trim();
        var curIso = document.getElementById('cur-currency-iso').value.trim().toUpperCase();
        var curSymbol = document.getElementById('cur-currency-symbol').value.trim();
        var curPrecision = parseInt(document.getElementById('cur-currency-precision').value, 10);
        // Клиентские проверки (D6) — все сразу, без alert и без запроса.
        f.errors = {
          name: curName ? '' : 'Заполните название',
          iso_code: curIso ? '' : 'Заполните ISO-код',
          icon: f.icon_uuid ? '' : 'Выберите иконку',
          form: '',
        };
        ['name', 'iso_code', 'icon', 'form'].forEach(curRenderFieldError);
        if (f.errors.name || f.errors.iso_code || f.errors.icon) {
          var bad = document.querySelector('#cur-currency-dialog .invalid');
          if (bad && bad.focus) bad.focus();
          return;
        }
        var curBody = {
          name: curName,
          iso_code: curIso,
          icon_uuid: f.icon_uuid,
          precision: isNaN(curPrecision) ? 2 : curPrecision,
          show_in_equivalent: document.getElementById('cur-currency-eq').checked,
        };
        if (curSymbol) curBody.symbol = curSymbol; // пустой — не отправляем: сервер подставит ISO-код (новая) / не тронет (правка)
        el.disabled = true;
        apiJson(f.uuid ? '/api/currencies/' + encodeURIComponent(f.uuid) : '/api/currencies', {
          method: f.uuid ? 'PATCH' : 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(curBody),
        })
          .then(function (saved) {
            if (!saved) return; // 401 — renderLogin() уже вызван
            closeCurCurrencyDialog();
            afterCurrencyWrite();
          })
          .catch(function (err) {
            // Окно могли закрыть, пока шёл запрос, — тогда показывать некуда.
            if (curCurrencyForm !== f) return;
            el.disabled = false; // форма остаётся открытой с введёнными значениями
            var b = err && err.body;
            var dupField = b && b.error === 'duplicate' && (b.field === 'iso_code' || b.field === 'name') ? b.field : null;
            if (dupField) {
              f.errors[dupField] = currencyErrorText(err);
              curRenderFieldError(dupField);
              var dupEl = document.getElementById(CUR_FIELD_IDS[dupField]);
              if (dupEl) dupEl.focus();
            } else {
              f.errors.form = 'Не удалось сохранить валюту: ' + currencyErrorText(err);
              curRenderFieldError('form');
            }
          });
        return;
      }
    });
  }

  // --- «ИИ» (view 'ai', add-ai-expense-text) -------------------------------
  // Пункт виден только по ответу GET /api/ai/status (wallet-ai): enabled и
  // в features есть parse_expense или statement_import; разделы экрана — по
  // своим features (add-ai-statement-import). Статус — один раз при открытии "Отчётов", вне
  // refreshPeriod (как refreshCurrencyPairs): от периода он не зависит, а
  // остальные вкладки его не ждут. В режиме "Посмотреть как клиент" пункт
  // скрыт всегда — запись ушла бы в кошелёк администратора, не клиента.
  //
  // aiStatus: null — ответа ещё нет, true/false — пункт показан/скрыт.
  // aiRestorePending — F5 пришёл на #/reports/ai раньше ответа статуса:
  // пока показан "Обзор", а когда статус придёт включённым — переключаемся
  // на "ИИ", если пользователь за это время никуда не ушёл сам.
  var aiStatus = null;
  var aiFeatures = []; // features из /api/ai/status, см. aiHas
  var aiRestorePending = false;

  function setAiNavVisible(visible) {
    var group = document.getElementById('nav-group-ai');
    if (group) group.hidden = !visible;
  }

  function refreshAiStatus() {
    aiStatus = null;
    aiFeatures = [];
    aiRestorePending = false; // просьбу восстановить "ИИ" ставит уже следующий switchReportsView (F5/popstate)
    setAiNavVisible(false);
    if (viewAsUser) {
      aiStatus = false;
      chatSetAvailable(false); // ответы шли бы по кошельку администратора
      return;
    }
    apiFetch('/api/ai/status', { credentials: 'include' })
      .then(function (res) {
        if (!res.ok) return null; // 401/403/5xx — пункт просто скрыт, сессией займутся другие запросы
        return res.json();
      })
      .then(function (data) {
        var ok = !!data && data.enabled === true && Array.isArray(data.features);
        // Чат — отдельно от пункта «ИИ» (add-web-chat, D5): только chat в
        // features не должен показывать пустой пункт меню.
        chatSetAvailable(ok && data.features.indexOf('chat') >= 0);
        if (!ok) return [];
        return data.features.filter(function (f) { return f === 'parse_expense' || f === 'statement_import'; });
      }, function () {
        chatSetAvailable(false);
        return [];
      })
      .then(function (features) {
        if (!document.getElementById('nav-group-ai')) return; // "Отчёты" уже закрыты
        var enabled = features.length > 0;
        aiStatus = enabled;
        aiFeatures = features;
        setAiNavVisible(enabled);
        renderAiRoot();
        stOnStatus();
        if (enabled && aiRestorePending && reportsView === 'over') {
          isApplyingHistoryState = true;
          switchReportsView('ai');
          isApplyingHistoryState = false;
          replaceReportsUrlState('ai');
        }
        aiRestorePending = false;
      });
  }

  // --- «Справка» (view 'docs', docs-assistant) ------------------------------
  // Вопрос своими словами → POST /api/docs/ask (wallet-docs через гейтвей) →
  // ответ текстом и «Источники». Пункт — по образцу «ИИ» (D1): виден только
  // при 200 на GET /api/docs/status, статус один раз при открытии «Отчётов»,
  // в режиме «Посмотреть как клиент» не запрашивается (D5) — токен
  // администраторский, ответ показал бы всю систему под видом клиента.
  // Область документации выбирает сервер по role/platform токена; клиент о
  // себе ничего не сообщает.
  //
  // docsStatus: null — ответа ещё нет, true/false — пункт показан/скрыт.
  // docsRestorePending — то же, что aiRestorePending: F5 на #/reports/docs
  // раньше ответа статуса.
  // Вопрос и ответ живут только здесь, в памяти: уход с экрана (docsReset из
  // switchReportsView), закрытие «Отчётов» и F5 их стирают — так по спеке.
  var DOCS_QUESTION_MAX = 1000;
  var docsStatus = null;
  var docsRestorePending = false;
  var docsQuestion = '';
  var docsBusy = false;
  var docsAttempt = 0; // токен запроса: ответ после ухода с экрана выбрасывается
  var docsResult = null; // { answer, sources } из POST /api/docs/ask
  var docsError = '';
  var docsLive = ''; // текст, пришедший потоком до события done
  var docsLivePaint = false; // перерисовка уже назначена на ближайший кадр
  var docsAbort = null; // AbortController идущего вопроса

  function setDocsNavVisible(visible) {
    var group = document.getElementById('nav-group-docs');
    if (group) group.hidden = !visible;
  }

  function refreshDocsStatus() {
    docsStatus = null;
    docsRestorePending = false;
    setDocsNavVisible(false);
    if (viewAsUser) {
      docsStatus = false;
      return;
    }
    apiFetch('/api/docs/status', { credentials: 'include' })
      .then(function (res) {
        // 404 — wallet-docs не подключён к гейтвею, 401/403/5xx — недоступен
        // этому пользователю. Повторов нет (D2): до следующего открытия «Отчётов».
        if (res.status !== 200) return null;
        return res.json().catch(function () { return null; });
      }, function () {
        return null; // сеть
      })
      .then(function (data) {
        if (!document.getElementById('nav-group-docs')) return; // «Отчёты» уже закрыты
        var enabled = !!data && data.enabled === true;
        docsStatus = enabled;
        setDocsNavVisible(enabled);
        if (enabled && docsRestorePending && reportsView === 'over') {
          isApplyingHistoryState = true;
          switchReportsView('docs');
          isApplyingHistoryState = false;
          replaceReportsUrlState('docs');
        }
        docsRestorePending = false;
      });
  }

  // Ушли с экрана — вопрос, ответ и запрос в полёте забываются.
  function docsReset() {
    docsAttempt++;
    if (docsAbort) docsAbort.abort(); // сервер прервёт генерацию
    docsAbort = null;
    docsLive = '';
    docsQuestion = '';
    docsBusy = false;
    docsResult = null;
    docsError = '';
    renderDocsRoot();
  }

  // Подпись источника (D4): роль — подсказка отображения, доступ к спекам
  // решает сервер. У администратора область — вся система, поэтому имя
  // репозитория нужно; остальным оно ничего не скажет. Повторы (несколько
  // фрагментов одного раздела) схлопываются, порядок — как у сервера.
  function docsSourceLines(sources) {
    var isAdmin = !!currentUser && currentUser.role === 'admin';
    var seen = {};
    var lines = [];
    (sources || []).forEach(function (s) {
      if (!s || !s.capability) return;
      var line = isAdmin && s.repo ? s.repo + ' · ' + s.capability : s.capability;
      if (seen[line]) return;
      seen[line] = true;
      lines.push(line);
    });
    return lines;
  }

  // --- Markdown ответа «Справки» (D3) ---------------------------------------
  // Небольшое подмножество, которое пишет LLM: заголовки, абзацы, **жирный**,
  // *курсив*, `код`, ```блоки```, списки -/*/+ и 1., цитаты >, таблицы |…|,
  // разделитель ---, ссылки [текст](http…). Правило безопасности одно: любой
  // кусок исходного текста попадает в HTML только через escapeHtml, теги
  // ставит сам рендерер. Поэтому <img onerror> из индекса остаётся текстом, а
  // ссылка — только на http(s) (javascript: и прочее — просто текст).
  // Вложенные списки уплощаются: для коротких ответов этого достаточно.
  var DOCS_CODE_OPEN = ''; // символы личного пользования — в ответе их не бывает
  var DOCS_CODE_CLOSE = '';

  function docsInlineHtml(text) {
    var codes = [];
    var s = text.replace(/`([^`\n]+)`/g, function (_, code) {
      codes.push('<code>' + escapeHtml(code) + '</code>');
      return DOCS_CODE_OPEN + (codes.length - 1) + DOCS_CODE_CLOSE;
    });
    s = escapeHtml(s);
    s = s.replace(/\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)/g, function (_, label, url) {
      return '<a href="' + url.replace(/"/g, '&quot;') + '" target="_blank" rel="noopener noreferrer">' + label + '</a>';
    });
    s = s.replace(/\*\*([^*\n]+?)\*\*/g, '<strong>$1</strong>');
    // __жирный__ — только на границе слова: иначе ловит идентификаторы (window.__x … y.__z).
    s = s.replace(/(^|[^\w])__(?!\s)([^_\n]+?)__(?!\w)/g, '$1<strong>$2</strong>');
    // *курсив*: не внутри слова и не «* » (маркер списка разобран раньше).
    s = s.replace(/(^|[^*\w])\*(?!\s)([^*\n]+?)\*(?![*\w])/g, '$1<em>$2</em>');
    return s.replace(new RegExp(DOCS_CODE_OPEN + '(\\d+)' + DOCS_CODE_CLOSE, 'g'), function (_, i) {
      return codes[+i];
    });
  }

  function docsTableCells(line) {
    return line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(function (c) { return c.trim(); });
  }

  function docsMarkdownHtml(md) {
    var lines = String(md).replace(/\r\n?/g, '\n').split('\n');
    var out = [];
    var para = [];
    var quote = [];
    var list = null; // { tag: 'ul'|'ol', items: [] }
    function flushPara() {
      if (para.length) out.push('<p>' + para.map(docsInlineHtml).join('<br>') + '</p>');
      para = [];
    }
    function flushQuote() {
      if (quote.length) out.push('<blockquote>' + quote.map(docsInlineHtml).join('<br>') + '</blockquote>');
      quote = [];
    }
    function flushList() {
      if (list) {
        out.push('<' + list.tag + '>' + list.items.map(function (it) {
          return '<li>' + docsInlineHtml(it) + '</li>';
        }).join('') + '</' + list.tag + '>');
      }
      list = null;
    }
    function flushAll() { flushPara(); flushQuote(); flushList(); }
    // Старший уровень заголовка в ответе станет h3 (h1/h2 заняты шапкой
    // страницы): LLM часто начинает с «##», и без сдвига всё было бы мельче.
    var topLevel = 6;
    lines.forEach(function (l) {
      var hm = /^\s{0,3}(#{1,6})\s/.exec(l);
      if (hm && hm[1].length < topLevel) topLevel = hm[1].length;
    });
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      var m;
      if (/^\s*```/.test(line)) {
        flushAll();
        var code = [];
        for (i++; i < lines.length && !/^\s*```/.test(lines[i]); i++) code.push(lines[i]);
        out.push('<pre><code>' + escapeHtml(code.join('\n')) + '</code></pre>');
        continue;
      }
      if (!line.trim()) { flushAll(); continue; }
      if ((m = /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line))) {
        flushAll();
        var h = Math.min(m[1].length - topLevel + 3, 6);
        out.push('<h' + h + '>' + docsInlineHtml(m[2]) + '</h' + h + '>');
        continue;
      }
      if (/^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(line)) { flushAll(); out.push('<hr>'); continue; }
      // Таблица: строка с | и следующая — разделитель |---|:--:|.
      if (line.indexOf('|') >= 0 && i + 1 < lines.length &&
          /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(lines[i + 1])) {
        flushAll();
        var head = docsTableCells(line);
        var rows = [];
        for (i += 2; i < lines.length && lines[i].indexOf('|') >= 0 && lines[i].trim(); i++) rows.push(docsTableCells(lines[i]));
        i--;
        out.push('<div class="docs-table-wrap"><table><thead><tr>' +
          head.map(function (c) { return '<th>' + docsInlineHtml(c) + '</th>'; }).join('') + '</tr></thead><tbody>' +
          rows.map(function (r) {
            return '<tr>' + r.map(function (c) { return '<td>' + docsInlineHtml(c) + '</td>'; }).join('') + '</tr>';
          }).join('') + '</tbody></table></div>');
        continue;
      }
      if ((m = /^\s*>\s?(.*)$/.exec(line))) { flushPara(); flushList(); quote.push(m[1]); continue; }
      if ((m = /^\s*([-*+]|\d+[.)])\s+(.*)$/.exec(line))) {
        flushPara(); flushQuote();
        var tag = /\d/.test(m[1]) ? 'ol' : 'ul';
        if (!list || list.tag !== tag) { flushList(); list = { tag: tag, items: [] }; }
        list.items.push(m[2]);
        continue;
      }
      // Продолжение пункта списка — строка с отступом сразу под ним.
      if (list && /^\s{2,}\S/.test(line)) { list.items[list.items.length - 1] += ' ' + line.trim(); continue; }
      flushQuote(); flushList();
      para.push(line.trim());
    }
    flushAll();
    return out.join('');
  }

  // Форма рисуется один раз за заход на экран, дальше меняется только
  // #docs-result и доступность кнопки — фокус и курсор в поле не теряются.
  function renderDocsRoot() {
    var root = document.getElementById('docs-root');
    if (!root) return;
    root.innerHTML =
      '<section class="report-section ai-input docs-ask">' +
      '<textarea id="docs-question" rows="3" maxlength="' + DOCS_QUESTION_MAX + '" ' +
      'placeholder="Ваш вопрос…" aria-label="Ваш вопрос">' + escapeHtml(docsQuestion) + '</textarea>' +
      '<div class="ai-input-row">' +
      '<span class="ai-counter">Ctrl+Enter — спросить</span>' +
      '<button type="button" class="btn" id="docs-ask-btn">Спросить</button>' +
      '</div>' +
      '<div id="docs-result" aria-live="polite"></div>' +
      '</section>';
    var textEl = document.getElementById('docs-question');
    textEl.addEventListener('input', function () {
      docsQuestion = textEl.value;
      docsUpdateButton();
    });
    // Enter — перенос строки (вопрос бывает в несколько строк), Ctrl/⌘+Enter — отправить.
    textEl.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter' && (ev.ctrlKey || ev.metaKey) && !ev.isComposing) {
        ev.preventDefault();
        docsAsk();
      }
    });
    document.getElementById('docs-ask-btn').addEventListener('click', docsAsk);
    docsUpdateButton();
    renderDocsResult();
  }

  function docsUpdateButton() {
    var btn = document.getElementById('docs-ask-btn');
    if (btn) btn.disabled = docsBusy || !docsQuestion.trim();
  }

  // Ответ — через docsMarkdownHtml, сообщения — через textContent/escapeHtml
  // (D3): HTML из индекса спек и сам вопрос не должны исполниться.
  function renderDocsResult() {
    var box = document.getElementById('docs-result');
    if (!box) return;
    // Экранный диктор читает готовый ответ, а не каждый кусок.
    box.setAttribute('aria-busy', docsBusy ? 'true' : 'false');
    if (docsBusy && docsLive) {
      // Меняется только текст: прокрутка карточки не сбивается.
      var liveEl = document.getElementById('docs-answer-text');
      if (!liveEl) {
        box.innerHTML = '<div class="docs-answer"><div class="docs-answer-text" id="docs-answer-text"></div></div>';
        liveEl = document.getElementById('docs-answer-text');
      }
      liveEl.innerHTML = docsMarkdownHtml(docsLive);
      return;
    }
    if (docsBusy) {
      box.innerHTML = '<div class="ai-status"><span class="ai-spinner" aria-hidden="true"></span>Ищу ответ…</div>';
      return;
    }
    if (docsError) {
      box.innerHTML = '<div class="ai-status ai-status-fail" role="alert"></div>';
      box.firstChild.textContent = docsError;
      return;
    }
    if (!docsResult) {
      box.innerHTML = '';
      return;
    }
    var lines = docsSourceLines(docsResult.sources);
    var shown = box.querySelector('.docs-answer');
    var scrollTop = shown ? shown.scrollTop : 0;
    box.innerHTML =
      '<div class="docs-answer">' +
      '<div class="docs-answer-text" id="docs-answer-text">' + docsMarkdownHtml(docsResult.answer) + '</div>' +
      (lines.length
        ? '<div class="docs-sources"><div class="docs-sources-label">Источники</div><ul>' +
          lines.map(function (l) { return '<li>' + escapeHtml(l) + '</li>'; }).join('') +
          '</ul></div>'
        : '') +
      '</div>';
    if (scrollTop) box.querySelector('.docs-answer').scrollTop = scrollTop;
  }

  // Куски приходят чаще кадров, а разбирается каждый раз весь текст.
  function docsPaintLive() {
    if (docsLivePaint) return;
    docsLivePaint = true;
    requestAnimationFrame(function () {
      docsLivePaint = false;
      if (docsBusy && docsLive) renderDocsResult();
    });
  }

  // Текст ошибки по ответу сервиса. 401 сюда приходит уже после попытки
  // тихого /auth/refresh в apiFetch; на экран входа не уводим — вопрос
  // должен остаться в поле.
  function docsErrorMessage(status, data) {
    if (status === 401) return 'Сессия истекла, войдите заново';
    if (status === 400) return (data && data.error) || 'Неверный вопрос';
    if (status === 429) return 'Слишком много вопросов подряд. Подождите минуту.';
    return 'Сервис ответов недоступен'; // 404/502/503 и всё прочее
  }

  function docsAsk() {
    var question = docsQuestion.trim();
    if (docsBusy || !question) return;
    var attempt = ++docsAttempt;
    docsBusy = true;
    docsError = '';
    docsResult = null;
    docsLive = '';
    docsAbort = typeof AbortController === 'undefined' ? null : new AbortController();
    docsUpdateButton();
    renderDocsResult();
    function current() { return attempt === docsAttempt; }
    function finish(result, error) {
      if (!current()) return; // ушли с экрана или закрыли «Отчёты»
      docsBusy = false;
      docsLive = ''; // незаконченный ответ не остаётся
      docsAbort = null;
      docsResult = result;
      docsError = error;
      docsUpdateButton();
      renderDocsResult();
    }
    function finishWith(status, data) {
      if (status === 200 && data && typeof data.answer === 'string') {
        finish({ answer: data.answer, sources: Array.isArray(data.sources) ? data.sources : [] }, '');
      } else {
        finish(null, docsErrorMessage(status === 200 ? 502 : status, data));
      }
    }
    function offline() { finish(null, 'Нет связи. Попробуйте позже.'); }

    var headers = { 'Content-Type': 'application/json' };
    if (sseSupported()) headers.Accept = 'text/event-stream';
    var options = {
      method: 'POST',
      credentials: 'include',
      headers: headers,
      body: JSON.stringify({ question: question }),
    };
    if (docsAbort) options.signal = docsAbort.signal;
    apiFetch('/api/docs/ask', options).then(function (res) {
      // Поток или ответ целиком (отказ, ошибка, старый сервис) — решает Content-Type.
      var type = res.headers.get('Content-Type') || '';
      if (!res.ok || !res.body || type.indexOf('text/event-stream') !== 0) {
        return res.json().catch(function () { return null; }).then(function (data) { finishWith(res.status, data); });
      }
      return sseRead(res.body, function (ev) {
        if (ev.type === 'delta' && typeof ev.data.text === 'string') {
          docsLive += ev.data.text;
          docsPaintLive();
        } else if (ev.type === 'done') {
          finishWith(200, ev.data);
          return false;
        } else if (ev.type === 'error') {
          finishWith(503, ev.data);
          return false;
        }
      }, current).then(function (closed) {
        if (closed) offline(); // закрыт без done — ответ не закончен
      });
    }).catch(offline);
  }

  // --- «ИИ» → «Трата своими словами» ---------------------------------------
  // Текст → задание parse_expense в wallet-ai → карточка черновика → запись
  // операции в wallet-api (POST /sync/push), тем же путём, что телефон и бот.
  // ИИ сам ничего не пишет: запись — только по кнопке "Записать". Если ИИ не
  // справился — та же карточка, заполненная вручную.
  //
  // aiPhase: 'input' — поле ввода (под ним, может быть, "Записано: …" или
  // причина отказа ИИ), 'parsing' — ждём задание, 'card' — карточка.
  // aiAttempt — токен попытки: каждый старт и каждая отмена его увеличивают,
  // ответ устаревшей попытки (отменённой, ушли с вкладки, закрыли "Отчёты")
  // выбрасывается, а не рисуется поверх текущего экрана.
  var AI_TEXT_MAX = 500;
  var AI_LAST_WALLET_KEY = 'aiLastWalletUuid';
  var aiPhase = 'input';
  var aiText = '';
  var aiAttempt = 0;
  var aiJobId = null;
  var aiFailure = null; // { message } — причина, почему черновика нет; под ней "Заполнить вручную"
  var aiDoneLine = ''; // "Записано: …" после успешной записи
  var aiCard = null; // см. aiNewCard
  var aiAccounts = null; // { wallets, categories } из GET /api/reports/accounts

  // UUID v4 через crypto.getRandomValues, не crypto.randomUUID: веб открывают
  // по http в LAN, а там randomUUID нет (не secure context).
  function uuidV4() {
    var b = crypto.getRandomValues(new Uint8Array(16));
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    var h = Array.prototype.map.call(b, function (x) { return (x < 16 ? '0' : '') + x.toString(16); }).join('');
    return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20);
  }

  function pad2(n) { return (n < 10 ? '0' : '') + n; }

  function localTime(d) {
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  // Последний кошелёк, с которого записали трату в этом браузере, — уходит в
  // default_wallet_uuid задания (у бота для этого /default). try/catch —
  // приватный режим/заблокированное хранилище просто теряют подсказку.
  function getAiLastWallet() {
    try {
      return localStorage.getItem(AI_LAST_WALLET_KEY) || '';
    } catch (e) {
      return '';
    }
  }

  function setAiLastWallet(uuid) {
    try {
      localStorage.setItem(AI_LAST_WALLET_KEY, uuid);
    } catch (e) {
      // не запомнили — в следующий раз ИИ просто не получит подсказку
    }
  }

  // Ответ "ИИ" дошёл, а "Отчёты" уже закрыты или пользователь на другой
  // попытке — такой ответ никуда не рисуется.
  function aiAttemptAlive(attempt) {
    return attempt === aiAttempt && !!document.getElementById('ai-root');
  }

  // Сброс при каждом заходе на "Отчёты" (renderReports): незавершённое
  // задание прошлого захода отменяется, карточка и текст не переживают ухода.
  function resetAi() {
    aiCancelParsing();
    aiPhase = 'input';
    aiText = '';
    aiFailure = null;
    aiDoneLine = '';
    aiCard = null;
    aiAccounts = null;
    stReset();
  }

  // Кошельки и категории для карточки — тот же /api/reports/accounts, что у
  // бота, через fetchReport (кэш). Системные категории (Transfer, Transfer
  // commission — system_kind 1/2) и архивные счета в списки не попадают.
  function aiLoadAccounts(force) {
    if (force) {
      Object.keys(reportsCache).forEach(function (k) {
        if (k.indexOf('accounts?') === 0) delete reportsCache[k];
      });
    }
    return fetchReport('accounts', {}).then(function (data) {
      if (!data) return null;
      var live = data.accounts.filter(function (a) { return !a.is_archived; });
      aiAccounts = {
        wallets: live.filter(function (a) { return a.kind === 'wallet'; }),
        categories: live.filter(function (a) { return a.kind === 'category' && a.system_kind === 0; }),
      };
      return aiAccounts;
    });
  }

  function aiFindWallet(uuid) {
    if (!aiAccounts || !uuid) return null;
    for (var i = 0; i < aiAccounts.wallets.length; i++) if (aiAccounts.wallets[i].uuid === uuid) return aiAccounts.wallets[i];
    return null;
  }

  function aiFindCategory(uuid) {
    if (!aiAccounts || !uuid) return null;
    for (var i = 0; i < aiAccounts.categories.length; i++) {
      if (aiAccounts.categories[i].uuid === uuid) return aiAccounts.categories[i];
    }
    return null;
  }

  // Карточка: batch_id и uuid операции — один раз при показе, повтор записи
  // после сбоя идёт с теми же значениями, и wallet-api вернёт тот же seq.
  function aiNewCard(sourceText) {
    var now = new Date();
    return {
      batchId: uuidV4(),
      opUuid: uuidV4(),
      sourceText: sourceText,
      amount: '',
      walletUuid: '',
      categoryUuid: '',
      date: isoDate(now),
      time: localTime(now),
      comment: sourceText,
      walletHint: '', // подпись/причина у поля кошелька
      walletAsk: false,
      categoryAsk: false,
      walletFirst: [], // uuid, которые resolver предложил первыми
      walletForce: null, // { uuid, name } — "всё равно в «…»" при currency_mismatch
      categoryFirst: [],
      notes: [],
      busy: false,
      error: '',
    };
  }

  var AI_NOTE_TEXT = {
    currency_dropped: 'Валюта из текста не учтена — сумма записывается в валюте кошелька',
    comment_truncated: 'Комментарий обрезан',
  };

  function aiCardFromDraft(result, sourceText) {
    var card = aiNewCard(sourceText);
    var e = result.expense || {};
    var r = result.resolution || {};
    card.amount = e.amount || '';
    if (e.datetime && /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(e.datetime)) {
      card.date = e.datetime.slice(0, 10);
      card.time = e.datetime.slice(11);
    }
    card.comment = e.comment || '';
    card.notes = (result.notes || []).map(function (n) { return AI_NOTE_TEXT[n] || n; });

    var cat = r.category || {};
    if (cat.kind === 'found' && cat.found) card.categoryUuid = cat.found.uuid;
    if (cat.kind === 'ask') card.categoryAsk = true;
    card.categoryFirst = (cat.candidates || []).map(function (c) { return c.uuid; });

    var w = r.wallet || {};
    card.walletFirst = (w.candidates || []).map(function (c) { return c.uuid; });
    if (w.kind === 'found' && w.found) {
      card.walletUuid = w.found.uuid;
      if (w.by_currency && e.currency_hint) card.walletHint = 'Выбран по валюте из текста (' + e.currency_hint + ')';
    } else if (w.kind === 'ask') {
      card.walletAsk = true;
      if (w.why === 'currency_mismatch' && w.force) {
        card.walletHint = 'В тексте ' + (e.currency_hint || '') + ', а «' + w.force.name + '» в ' + w.force.iso_code;
        card.walletForce = { uuid: w.force.uuid, name: w.force.name };
      }
    } else if (w.kind === 'reject') {
      if (w.why === 'no_wallet_in_currency') card.walletHint = 'Нет кошелька в ' + (e.currency_hint || 'этой валюте');
      else if (w.why === 'no_wallets') card.walletHint = 'В кошельке нет ни одного счёта — создайте его в приложении';
    }
    return card;
  }

  // Проверки перед записью: сумма — положительное число не больше чем с
  // precision знаками выбранного кошелька, дата и время — не в будущем.
  function aiCardProblems(card) {
    var p = { amount: false, date: false, missing: false };
    var amount = card.amount.trim().replace(',', '.');
    var wallet = aiFindWallet(card.walletUuid);
    var m = /^(\d+)(?:\.(\d+))?$/.exec(amount);
    if (!m || parseFloat(amount) <= 0) p.amount = true;
    else if (wallet && m[2] && m[2].length > parseInt(wallet.precision || '2', 10)) p.amount = true;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(card.date) || !/^\d{2}:\d{2}(:\d{2})?$/.test(card.time)) {
      p.date = true;
    } else {
      var t = card.time.length === 5 ? card.time + ':00' : card.time;
      if (new Date(card.date + 'T' + t) > new Date()) p.date = true;
    }
    if (!wallet || !aiFindCategory(card.categoryUuid)) p.missing = true;
    return p;
  }

  // Список: сначала предложенные resolver (в их порядке), затем
  // "всё равно в «…»" (currency_mismatch), затем остальные по имени.
  function aiOptionsHtml(items, selected, firstUuids, force, placeholder) {
    var first = [];
    firstUuids.forEach(function (u) {
      items.forEach(function (a) { if (a.uuid === u && first.indexOf(a) < 0) first.push(a); });
    });
    var forced = null;
    if (force) {
      items.forEach(function (a) { if (a.uuid === force.uuid) forced = a; });
    }
    var rest = items.filter(function (a) { return first.indexOf(a) < 0 && a !== forced; });
    // data-icon/data-sub читает pillSelectHtml: иконка счёта, у кошелька ещё код валюты.
    function opt(a, label, sub) {
      return '<option value="' + escapeHtml(a.uuid) + '"' + (a.uuid === selected ? ' selected' : '') +
        (a.icon_sha256 ? ' data-icon="' + escapeHtml(a.icon_sha256) + '"' : '') +
        (sub ? ' data-sub="' + escapeHtml(sub) + '"' : '') + '>' + escapeHtml(label) + '</option>';
    }
    return '<option value=""' + (selected ? '' : ' selected') + '>' + escapeHtml(placeholder) + '</option>' +
      first.map(function (a) { return opt(a, a.name, a.iso_code); }).join('') +
      (forced ? opt(forced, forced.name + ' — всё равно в «' + forced.name + '»', '') : '') +
      rest.map(function (a) { return opt(a, a.name, a.iso_code); }).join('');
  }

  function aiCardHtml(card) {
    if (!aiAccounts) return '<section class="report-section ai-card"><p class="sub">Загрузка кошельков…</p></section>';
    var wallet = aiFindWallet(card.walletUuid);
    var walletLabel = card.walletAsk && !card.walletUuid ? 'С какого кошелька?' : 'Кошелёк';
    var categoryLabel = card.categoryAsk && !card.categoryUuid ? 'Какая категория?' : 'Категория';
    return (
      '<section class="report-section ai-card" id="ai-card">' +
      '<p class="ai-card-lead">' + (card.fromDraft ? 'Понял из текста — проверьте перед записью:' : 'Заполните трату:') + '</p>' +
      '<div class="ai-card-grid">' +
      '<label class="ai-field">Сумма<span class="ai-amount-row">' +
      '<input type="text" inputmode="decimal" id="ai-amount" autocomplete="off" value="' + escapeHtml(card.amount) + '">' +
      '<span class="ai-currency" id="ai-currency">' + escapeHtml(wallet ? wallet.iso_code : '—') + '</span>' +
      '</span></label>' +
      '<div class="ai-field"><span id="ai-wallet-label">' + walletLabel + '</span>' +
      pillSelectHtml('ai-wallet',
        aiOptionsHtml(aiAccounts.wallets, card.walletUuid, card.walletFirst, card.walletForce, 'Выберите кошелёк')) +
      (card.walletHint ? '<span class="ai-field-hint">' + escapeHtml(card.walletHint) + '</span>' : '') +
      '</div>' +
      '<div class="ai-field"><span id="ai-category-label">' + categoryLabel + '</span>' +
      pillSelectHtml('ai-category',
        aiOptionsHtml(aiAccounts.categories, card.categoryUuid, card.categoryFirst, null, 'Выберите категорию')) +
      '</div>' +
      '<label class="ai-field">Дата и время<span class="ai-datetime-row">' +
      '<input type="date" id="ai-date" value="' + escapeHtml(card.date) + '">' +
      '<input type="time" id="ai-time" step="1" value="' + escapeHtml(card.time) + '">' +
      '</span></label>' +
      '<label class="ai-field ai-field-wide">Комментарий' +
      '<input type="text" id="ai-comment" value="' + escapeHtml(card.comment) + '"></label>' +
      '</div>' +
      (card.notes.length ? '<ul class="ai-notes">' + card.notes.map(function (n) {
        return '<li>' + escapeHtml(n) + '</li>';
      }).join('') + '</ul>' : '') +
      (card.sourceText ? '<p class="ai-source">Исходный текст: «' + escapeHtml(card.sourceText) + '»</p>' : '') +
      '<p class="err ai-card-error" id="ai-card-error"' + (card.error ? '' : ' hidden') + '>' + escapeHtml(card.error) + '</p>' +
      '<div class="ai-card-actions">' +
      '<button type="button" class="btn" id="ai-save-btn">' + (card.busy ? 'Записываю…' : 'Записать') + '</button>' +
      '<button type="button" class="btn btn-secondary" id="ai-card-cancel-btn">Отмена</button>' +
      '</div>' +
      '</section>'
    );
  }

  function renderAiRoot() {
    var root = document.getElementById('ai-root');
    if (!root) return;
    // Раздел — только если wallet-ai объявил parse_expense (без базы ai
    // бывает и наоборот: только импорт, см. aiHas).
    if (!aiHas('parse_expense')) {
      root.innerHTML = '';
      return;
    }
    var parsing = aiPhase === 'parsing';
    var status = '';
    if (parsing) {
      status = '<div class="ai-status"><span class="ai-spinner" aria-hidden="true"></span>Разбираю…' +
        '<button type="button" class="btn btn-secondary" id="ai-cancel-btn">Отменить</button></div>';
    } else if (aiPhase === 'input' && aiFailure) {
      status = '<div class="ai-status ai-status-fail"><span>' + escapeHtml(aiFailure.message) + '</span>' +
        '<button type="button" class="btn btn-secondary" id="ai-manual-btn">Заполнить вручную</button></div>';
    } else if (aiPhase === 'input' && aiDoneLine) {
      status = '<div class="ai-status ai-status-done">' + aiDoneLine + '</div>';
    }
    root.innerHTML =
      '<section class="report-section ai-input">' +
      '<h2>Трата своими словами</h2>' +
      '<textarea id="ai-text" rows="3" placeholder="Например: вчера такси 450 с тинькоффа"' +
      (parsing || aiPhase === 'card' ? ' disabled' : '') + '>' + escapeHtml(aiText) + '</textarea>' +
      '<div class="ai-input-row">' +
      '<span class="ai-counter" id="ai-counter"></span>' +
      (aiPhase === 'card' ? '' : '<button type="button" class="btn" id="ai-parse-btn">Разобрать</button>') +
      '</div>' +
      status +
      '</section>' +
      (aiPhase === 'card' && aiCard ? aiCardHtml(aiCard) : '');
    wireAiRoot();
    aiUpdateInputState();
    if (aiPhase === 'card' && aiCard) aiUpdateCardState();
  }

  function aiUpdateInputState() {
    var len = aiText.length;
    var counter = document.getElementById('ai-counter');
    if (counter) {
      counter.textContent = len + ' / ' + AI_TEXT_MAX;
      counter.classList.toggle('over', len > AI_TEXT_MAX);
    }
    var btn = document.getElementById('ai-parse-btn');
    if (btn) btn.disabled = aiPhase !== 'input' || !aiText.trim() || len > AI_TEXT_MAX;
  }

  // Подсветка полей и доступность "Записать" — на каждое изменение, без
  // перерисовки карточки (иначе ввод терял бы фокус на каждом символе).
  function aiUpdateCardState() {
    if (!aiCard || !aiAccounts) return;
    var p = aiCardProblems(aiCard);
    var amountEl = document.getElementById('ai-amount');
    if (!amountEl) return;
    amountEl.classList.toggle('invalid', p.amount && aiCard.amount !== '');
    document.getElementById('ai-date').classList.toggle('invalid', p.date);
    document.getElementById('ai-time').classList.toggle('invalid', p.date);
    var wallet = aiFindWallet(aiCard.walletUuid);
    document.getElementById('ai-currency').textContent = wallet ? wallet.iso_code : '—';
    document.getElementById('ai-wallet-label').textContent =
      aiCard.walletAsk && !aiCard.walletUuid ? 'С какого кошелька?' : 'Кошелёк';
    document.getElementById('ai-category-label').textContent =
      aiCard.categoryAsk && !aiCard.categoryUuid ? 'Какая категория?' : 'Категория';
    document.getElementById('ai-save-btn').disabled = aiCard.busy || p.amount || p.date || p.missing;
    var errEl = document.getElementById('ai-card-error');
    errEl.textContent = aiCard.error;
    errEl.hidden = !aiCard.error;
  }

  function wireAiRoot() {
    var textEl = document.getElementById('ai-text');
    textEl.addEventListener('input', function () {
      aiText = textEl.value;
      aiUpdateInputState();
    });
    // Enter — разобрать, Shift+Enter — перенос строки.
    textEl.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter' && !ev.shiftKey && !ev.isComposing) {
        ev.preventDefault();
        aiStartParse();
      }
    });
    var parseBtn = document.getElementById('ai-parse-btn');
    if (parseBtn) parseBtn.addEventListener('click', aiStartParse);
    var cancelBtn = document.getElementById('ai-cancel-btn');
    if (cancelBtn) {
      cancelBtn.addEventListener('click', function () {
        aiCancelParsing();
        renderAiRoot();
      });
    }
    var manualBtn = document.getElementById('ai-manual-btn');
    if (manualBtn) manualBtn.addEventListener('click', aiOpenManual);
    if (aiPhase === 'card' && aiCard && aiAccounts) wireAiCard();
  }

  function wireAiCard() {
    function bind(id, field, event) {
      var el = document.getElementById(id);
      el.addEventListener(event, function () {
        aiCard[field] = el.value;
        aiCard.error = '';
        aiUpdateCardState();
      });
    }
    bind('ai-amount', 'amount', 'input');
    bind('ai-wallet', 'walletUuid', 'change');
    bind('ai-category', 'categoryUuid', 'change');
    bind('ai-date', 'date', 'input');
    bind('ai-time', 'time', 'input');
    bind('ai-comment', 'comment', 'input');
    document.getElementById('ai-save-btn').addEventListener('click', function () { aiPush(); });
    document.getElementById('ai-card-cancel-btn').addEventListener('click', function () {
      aiCard = null;
      aiPhase = 'input';
      renderAiRoot();
    });
  }

  function aiFail(message) {
    aiPhase = 'input';
    aiFailure = { message: message };
    aiJobId = null;
    renderAiRoot();
  }

  var AI_REJECT_TEXT = {
    amount_not_in_text: 'суммы нет в тексте',
    future_date: 'дата в будущем',
    too_old: 'дата старше года',
  };

  function aiStartParse() {
    var text = aiText.trim();
    if (aiPhase !== 'input' || !text || aiText.length > AI_TEXT_MAX) return;
    aiAttempt++;
    var attempt = aiAttempt;
    aiPhase = 'parsing';
    aiFailure = null;
    aiDoneLine = '';
    aiCard = null;
    aiJobId = null;
    renderAiRoot();

    var now = new Date();
    var input = { text: text, now: { date: isoDate(now), time: localTime(now) } };
    var lastWallet = getAiLastWallet();
    if (lastWallet) input.default_wallet_uuid = lastWallet;
    // Загружаем списки параллельно с разбором — к карточке они уже будут.
    aiLoadAccounts(false).catch(function () { /* покажем ошибку уже на карточке */ });

    apiFetch('/api/ai/jobs', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind: 'parse_expense', idempotency_key: 'web:' + uuidV4(), input: input }),
    })
      .then(function (res) {
        if (res.status === 401) {
          renderLogin();
          return null;
        }
        return res.json().catch(function () { return {}; }).then(function (data) {
          if (res.status === 202) return data;
          var err = new Error(data && data.error ? data.error : 'HTTP ' + res.status);
          err.status = res.status;
          throw err;
        });
      })
      .then(function (data) {
        if (!data) return;
        if (!aiAttemptAlive(attempt)) {
          // Отменили, пока задание создавалось, — снимаем и его.
          if (data.job_id) aiDeleteJob(data.job_id);
          return;
        }
        aiJobId = data.job_id;
        aiPoll(attempt, data.job_id);
      })
      .catch(function (err) {
        if (!aiAttemptAlive(attempt)) return;
        if (err.status === 429) aiFail('ИИ занят, попробуйте через минуту');
        else if (err.status === 503) aiFail('ИИ сейчас выключен');
        else aiFail('Не удалось отправить текст ИИ: ' + err.message);
      });
  }

  // Long-poll: ?wait=25 (до 30 с таймаута гейтвея), пока задание queued/running.
  function aiPoll(attempt, jobId) {
    apiFetch('/api/ai/jobs/' + encodeURIComponent(jobId) + '?wait=25', { credentials: 'include' })
      .then(function (res) {
        if (!aiAttemptAlive(attempt)) {
          if (!document.getElementById('ai-root')) aiDeleteJob(jobId); // "Отчёты" закрыли посреди разбора
          return null;
        }
        if (res.status === 401) {
          renderLogin();
          return null;
        }
        if (res.status === 404) {
          aiFail('Результат потерялся, попробуйте ещё раз');
          return null;
        }
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.json();
      })
      .then(function (job) {
        if (!job || !aiAttemptAlive(attempt)) return;
        if (job.status === 'queued' || job.status === 'running') {
          aiPoll(attempt, jobId);
          return;
        }
        aiJobId = null;
        if (job.status === 'failed') {
          aiFail('ИИ не ответил вовремя');
          return;
        }
        if (job.status !== 'done' || !job.result) {
          aiFail('Разбор прерван, попробуйте ещё раз');
          return;
        }
        aiHandleResult(job.result);
      })
      .catch(function (err) {
        if (!aiAttemptAlive(attempt)) return;
        aiFail('Не удалось получить ответ ИИ: ' + err.message);
      });
  }

  function aiHandleResult(result) {
    if (result.outcome === 'draft') {
      aiCard = aiCardFromDraft(result, aiText.trim());
      aiCard.fromDraft = true;
      aiPhase = 'card';
      aiShowCard();
      return;
    }
    if (result.outcome === 'not_expense') {
      aiFail('Не нашёл тут трату');
      return;
    }
    var reasons = [];
    (result.reasons || []).forEach(function (r) {
      var t = AI_REJECT_TEXT[r] || 'сумма или дата';
      if (reasons.indexOf(t) < 0) reasons.push(t);
    });
    aiFail('Не получилось разобрать: ' + (reasons.length ? reasons.join(', ') : 'сумма или дата'));
  }

  // Карточка рисуется сразу, а списки догружаются (обычно они уже в кэше).
  function aiShowCard() {
    renderAiRoot();
    aiLoadAccounts(false)
      .then(function (accounts) {
        if (!accounts || aiPhase !== 'card') return;
        // Предвыбор resolver, которого нет в живых списках (архивный счёт),
        // не оставляем выбранным "в никуда".
        if (aiCard.walletUuid && !aiFindWallet(aiCard.walletUuid)) aiCard.walletUuid = '';
        if (aiCard.categoryUuid && !aiFindCategory(aiCard.categoryUuid)) aiCard.categoryUuid = '';
        renderAiRoot();
      })
      .catch(function (err) {
        var root = document.getElementById('ai-card');
        if (root) root.innerHTML = reportsErrorHtml('Не удалось загрузить кошельки: ' + err.message);
      });
  }

  function aiOpenManual() {
    aiCard = aiNewCard(aiText.trim());
    aiCard.fromDraft = false;
    aiFailure = null;
    aiPhase = 'card';
    aiShowCard();
  }

  function aiDeleteJob(jobId) {
    apiFetch('/api/ai/jobs/' + encodeURIComponent(jobId), { method: 'DELETE', credentials: 'include' })
      .catch(function () { /* не снялось — задание само истечёт через TTL */ });
  }

  // "Отменить", уход с вкладки "ИИ" и новый заход на "Отчёты": текущая
  // попытка устаревает, задание снимается, текст остаётся в поле.
  function aiCancelParsing() {
    if (aiPhase !== 'parsing') return;
    aiAttempt++;
    aiPhase = 'input';
    if (aiJobId) aiDeleteJob(aiJobId);
    aiJobId = null;
  }

  var AI_PUSH_ERROR_TEXT = {
    reader_cannot_write: 'Вы читатель в этом кошельке — записывать траты нельзя',
    missing_reference: 'Кошелёк или категория удалены — выберите другие',
  };

  // POST /sync/push — одна операция (add-manual-operation: общая запись для
  // ИИ-карточки и формы «+ Операция»). op — строка operation[]; batchId —
  // ключ идемпотентности, повтор с тем же значением безопасен. Один повтор
  // после 403 device_required (сессия, выпущенная до выдачи браузеру device_id:
  // /auth/refresh даёт токен с ним). Результат —
  // {unauthorized: true} (401, уже показан экран входа), либо
  // {ok, status, code, data}: code — поле error ответа; status 0 — сеть.
  function pushOperation(op, batchId, retriedDevice) {
    return apiFetch('/sync/push', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        batch_id: batchId,
        device_name: 'Веб-браузер',
        changes: { operation: [op] },
      }),
    })
      .then(function (res) {
        if (res.status === 401) {
          renderLogin();
          return { unauthorized: true };
        }
        return res.json().catch(function () { return {}; }).then(function (data) {
          var code = data && data.error ? data.error : '';
          if (res.status === 403 && code === 'device_required' && !retriedDevice) {
            return fetch('/auth/refresh', { method: 'POST', credentials: 'include' }).then(function () {
              return pushOperation(op, batchId, true);
            });
          }
          return { ok: res.ok, status: res.status, code: code, data: data };
        });
      })
      .catch(function () {
        return { ok: false, status: 0, code: '', data: {} };
      });
  }

  // Запись операции расхода из карточки ИИ: acc_fr — кошелёк, acc_to —
  // категория.
  function aiPush() {
    var card = aiCard;
    if (!card || card.busy) return;
    var p = aiCardProblems(card);
    if (p.amount || p.date || p.missing) return;
    var wallet = aiFindWallet(card.walletUuid);
    var category = aiFindCategory(card.categoryUuid);
    var amount = card.amount.trim().replace(',', '.');
    var time = card.time.length === 5 ? card.time + ':00' : card.time;
    card.busy = true;
    card.error = '';
    var saveBtn = document.getElementById('ai-save-btn');
    if (saveBtn) saveBtn.textContent = 'Записываю…';
    aiUpdateCardState();

    function finish(error) {
      card.busy = false;
      card.error = error;
      if (aiCard !== card) return;
      var btn = document.getElementById('ai-save-btn');
      if (btn) btn.textContent = 'Записать';
      aiUpdateCardState();
    }

    pushOperation({
      uuid: card.opUuid,
      date: card.date + ' ' + time,
      acc_fr_uuid: wallet.uuid,
      acc_to_uuid: category.uuid,
      amount: amount,
      comment: card.comment,
    }, card.batchId).then(function (r) {
      if (r.unauthorized) return;
      if (r.ok) {
        setAiLastWallet(wallet.uuid);
        aiDoneLine = 'Записано: ' + fmtNative(amount, wallet.symbol || wallet.iso_code) + ' · ' +
          escapeHtml(category.name) + ' · ' + escapeHtml(wallet.name);
        aiCard = null;
        aiText = '';
        aiPhase = 'input';
        renderAiRoot();
        // Новая трата должна появиться в отчётах без F5 — как при смене периода.
        reportsCache = {};
        refreshPeriod();
        return;
      }
      if (r.status === 403 && r.code === 'device_required') {
        // Повтор после /auth/refresh уже был в pushOperation.
        finish('Перезайдите, чтобы записывать траты из браузера');
        return;
      }
      if (r.status === 409 && r.code === 'missing_reference') {
        finish(AI_PUSH_ERROR_TEXT.missing_reference);
        aiLoadAccounts(true).then(function () {
          if (aiCard !== card) return;
          if (!aiFindWallet(card.walletUuid)) card.walletUuid = '';
          if (!aiFindCategory(card.categoryUuid)) card.categoryUuid = '';
          renderAiRoot();
        });
        return;
      }
      if (r.status === 0 || r.status >= 500) {
        finish('Не удалось записать, попробуйте ещё раз');
        return;
      }
      finish(AI_PUSH_ERROR_TEXT[r.code] || r.code || 'HTTP ' + r.status);
    });
  }

  // --- «Список операций» → «+ Операция» (add-manual-operation) ---------------
  // Ручная запись ОДНОЙ проводки дохода или расхода: форма в <dialog> (на
  // телефоне — на весь экран), запись — pushOperation() (тот же путь, что у
  // ИИ-карточки). Расход: кошелёк → статья, доход: статья → кошелёк. Кошельки и
  // статьи — из aiLoadAccounts() (общий справочник с ИИ), без долговых
  // кошельков; статьи фильтруются по category_kind (0 расход, 1 доход, 2 оба),
  // а пока wallet-report его не отдаёт — показываются все.
  var opForm = null; // null — форма закрыта
  var opFlash = null; // {html, date} — строка «Записано: …» над лентой

  var OP_ERROR_TEXT = {
    reader_cannot_write: 'Вы читатель в этом леджере — добавлять операции нельзя',
    missing_reference: 'Кошелёк или статья удалены — выберите другие',
  };

  function opDialogEl() {
    return document.getElementById('op-dialog');
  }

  function opNewForm() {
    var now = new Date();
    return {
      batchId: uuidV4(), // один раз на открытие: повтор после сбоя идёт с теми же значениями
      opUuid: uuidV4(),
      type: 'expense', // 'expense' | 'income'
      amount: '',
      amountTouched: false,
      walletUuid: '',
      categoryUuid: '',
      date: isoDate(now),
      time: pad2(now.getHours()) + ':' + pad2(now.getMinutes()),
      comment: '',
      loading: true,
      loadError: '',
      busy: false,
      error: '',
    };
  }

  function opWallets() {
    if (!aiAccounts) return [];
    return aiAccounts.wallets.filter(function (a) { return !a.counterparty_uuid; });
  }

  // Статьи под тип операции. Нет category_kind (старый wallet-report) — все.
  function opCategories(type) {
    if (!aiAccounts) return [];
    return aiAccounts.categories.filter(function (a) {
      if (typeof a.category_kind !== 'number') return true;
      return a.category_kind === 2 || a.category_kind === (type === 'income' ? 1 : 0);
    });
  }

  // Строки пилюли «Кошелёк»/«Статья»: иконка счёта, у кошелька ещё код валюты.
  function opPillItems(accounts, withIso) {
    return accounts.map(function (a) {
      return { value: a.uuid, label: a.name, sub: withIso ? (a.iso_code || '') : '', icon: a.icon_sha256 || '' };
    });
  }

  function opFindIn(list, uuid) {
    if (!uuid) return null;
    for (var i = 0; i < list.length; i++) if (list[i].uuid === uuid) return list[i];
    return null;
  }

  // Что не так с полями. amount — текст подсказки или '' (пустую сумму до
  // первого ввода не ругаем, но «Записать» остаётся неактивной).
  function opProblems(f) {
    var p = { amount: '', amountEmpty: false, wallet: false, category: false, date: false };
    var wallet = opFindIn(opWallets(), f.walletUuid);
    var raw = f.amount.trim().replace(',', '.');
    var m = /^(\d+)(?:\.(\d+))?$/.exec(raw);
    var precision = wallet ? parseInt(wallet.precision || '2', 10) : 2;
    if (!raw) {
      p.amountEmpty = true;
    } else if (!m || parseFloat(raw) <= 0) {
      p.amount = 'Сумма — положительное число';
    } else if (m[2] && m[2].length > precision) {
      p.amount = precision === 0 ? 'В этой валюте без дробной части' : 'Не больше ' + precision + ' знаков после запятой';
    }
    if (!wallet) p.wallet = true;
    if (!opFindIn(opCategories(f.type), f.categoryUuid)) p.category = true;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(f.date)) p.date = true;
    return p;
  }

  function opHasProblems(p) {
    return !!(p.amount || p.amountEmpty || p.wallet || p.category || p.date);
  }

  function opFormHtml(f) {
    var title = '<h2 class="cur-dialog-title">Новая операция</h2>';
    if (f.loading) return '<div class="cur-dialog-body">' + title + '<p class="sub">Загрузка…</p></div>';
    if (f.loadError) {
      return '<div class="cur-dialog-body">' + title + reportsErrorHtml(f.loadError) +
        '<div class="ai-card-actions"><button type="button" class="btn btn-secondary" id="op-cancel-btn">Закрыть</button></div></div>';
    }
    var wallet = opFindIn(opWallets(), f.walletUuid);
    function seg(type, label) {
      return '<button type="button" class="ops-seg-btn' + (f.type === type ? ' active' : '') +
        '" data-op-type="' + type + '">' + label + '</button>';
    }
    return (
      '<form class="cur-dialog-body op-form" method="dialog" novalidate>' + title +
      '<div class="ops-seg-group op-type" role="group" aria-label="Тип операции">' +
      seg('expense', 'Расход') + seg('income', 'Доход') + '</div>' +
      '<div class="ai-card-grid">' +
      '<label class="ai-field">Сумма<span class="ai-amount-row">' +
      '<input type="text" inputmode="decimal" id="op-amount" autocomplete="off" value="' + escapeHtml(f.amount) + '">' +
      '<span class="ai-currency" id="op-currency">' + escapeHtml(wallet ? wallet.iso_code : '—') + '</span>' +
      '</span><span class="ai-field-hint" id="op-amount-hint" hidden></span></label>' +
      '<div class="ai-field">Кошелёк' +
      pillPickerHtml('op-wallet', opPillItems(opWallets(), true), f.walletUuid, { placeholder: 'Выберите кошелёк' }) + '</div>' +
      '<div class="ai-field">Статья' +
      pillPickerHtml('op-category', opPillItems(opCategories(f.type), false), f.categoryUuid, { placeholder: 'Выберите статью' }) + '</div>' +
      '<label class="ai-field">Дата и время<span class="ai-datetime-row">' +
      '<input type="date" id="op-date" value="' + escapeHtml(f.date) + '">' +
      '<input type="time" id="op-time" value="' + escapeHtml(f.time) + '">' +
      '</span></label>' +
      '<label class="ai-field ai-field-wide">Комментарий' +
      '<input type="text" id="op-comment" value="' + escapeHtml(f.comment) + '"></label>' +
      '</div>' +
      '<p class="err ai-card-error" id="op-error" hidden></p>' +
      '<div class="ai-card-actions">' +
      '<button type="button" class="btn" id="op-save-btn">Записать</button>' +
      '<button type="button" class="btn btn-secondary" id="op-cancel-btn">Отмена</button>' +
      '</div></form>'
    );
  }

  function renderOpDialog() {
    var dlg = opDialogEl();
    if (!dlg || !opForm) return;
    dlg.innerHTML = opFormHtml(opForm);
    opUpdateState();
  }

  // Подсветка полей, подсказка по сумме, кнопка и ошибка — без перерисовки,
  // чтобы не терять фокус и позицию курсора при вводе.
  function opUpdateState() {
    var f = opForm;
    if (!f || f.loading || f.loadError) return;
    var p = opProblems(f);
    var amountEl = document.getElementById('op-amount');
    var hintEl = document.getElementById('op-amount-hint');
    var shown = f.amountTouched && !!p.amount;
    if (amountEl) amountEl.classList.toggle('invalid', shown);
    if (hintEl) {
      hintEl.hidden = !shown;
      hintEl.textContent = shown ? p.amount : '';
    }
    var wallet = opFindIn(opWallets(), f.walletUuid);
    var curEl = document.getElementById('op-currency');
    if (curEl) curEl.textContent = wallet ? wallet.iso_code : '—';
    var dateEl = document.getElementById('op-date');
    if (dateEl) dateEl.classList.toggle('invalid', p.date);
    var saveBtn = document.getElementById('op-save-btn');
    if (saveBtn) {
      saveBtn.disabled = f.busy || opHasProblems(p);
      saveBtn.textContent = f.busy ? 'Записываю…' : 'Записать';
    }
    var errEl = document.getElementById('op-error');
    if (errEl) {
      errEl.hidden = !f.error;
      errEl.textContent = f.error;
    }
  }

  function opOpen() {
    var dlg = opDialogEl();
    if (!dlg || opForm) return;
    var f = opNewForm();
    opForm = f;
    renderOpDialog();
    if (!dlg.open) dlg.showModal();
    aiLoadAccounts(false)
      .then(function (data) {
        if (opForm !== f) return;
        if (!data) { // 401 — сессией займётся общий обработчик
          opClose();
          return;
        }
        f.loading = false;
        // Кошелёк по умолчанию — последний, с которого записывали в этом браузере.
        var last = getAiLastWallet();
        if (last && opFindIn(opWallets(), last)) f.walletUuid = last;
        renderOpDialog();
        var amountEl = document.getElementById('op-amount');
        if (amountEl) amountEl.focus();
      })
      .catch(function (err) {
        if (opForm !== f) return;
        f.loading = false;
        f.loadError = 'Не удалось загрузить кошельки: ' + err.message;
        renderOpDialog();
      });
  }

  function opClose() {
    opForm = null;
    var dlg = opDialogEl();
    if (dlg && dlg.open) dlg.close();
  }

  function opSetType(type) {
    var f = opForm;
    if (!f || f.busy || f.type === type) return;
    f.type = type;
    // Статья не подходит новому типу — сбрасываем; остальное сохраняется.
    if (!opFindIn(opCategories(type), f.categoryUuid)) f.categoryUuid = '';
    renderOpDialog();
  }

  function opRenderFlash() {
    var el = document.getElementById('ops-flash');
    if (!el) return;
    if (!opFlash) {
      el.hidden = true;
      el.innerHTML = '';
      return;
    }
    var from = document.getElementById('period-from').value;
    var to = document.getElementById('period-to').value;
    var outside = opFlash.date < from || opFlash.date > to;
    el.hidden = false;
    el.innerHTML = '<span>' + opFlash.html + (outside ? ' — вне выбранного периода' : '') + '</span>' +
      (outside ? '<button type="button" class="btn btn-secondary" id="op-flash-show-btn">Показать</button>' : '');
  }

  // «Показать»: период — на календарный месяц операции, как ручной выбор.
  function opShowFlashPeriod() {
    if (!opFlash) return;
    var from = opFlash.date.slice(0, 8) + '01';
    var to = lastDayOfMonth(from);
    document.getElementById('period-from').value = from;
    document.getElementById('period-to').value = to;
    setPeriodPreference(from, to, groupByValue());
    opFlash = null;
    opRenderFlash();
    refreshPeriod();
  }

  function opSave() {
    var f = opForm;
    if (!f || f.busy) return;
    var p = opProblems(f);
    if (opHasProblems(p)) return;
    var wallet = opFindIn(opWallets(), f.walletUuid);
    var category = opFindIn(opCategories(f.type), f.categoryUuid);
    var amount = f.amount.trim().replace(',', '.');
    var time = f.time || '00:00';
    if (time.length === 5) time += ':00';
    var income = f.type === 'income';
    f.busy = true;
    f.error = '';
    opUpdateState();

    function finish(error) {
      f.busy = false;
      f.error = error;
      if (opForm !== f) return;
      opUpdateState();
    }

    pushOperation({
      uuid: f.opUuid,
      date: f.date + ' ' + time,
      acc_fr_uuid: income ? category.uuid : wallet.uuid,
      acc_to_uuid: income ? wallet.uuid : category.uuid,
      amount: amount,
      comment: f.comment,
    }, f.batchId).then(function (r) {
      if (r.unauthorized) return;
      if (r.ok) {
        setAiLastWallet(wallet.uuid);
        opFlash = {
          date: f.date,
          html: 'Записано: ' + fmtNative(amount, wallet.symbol || wallet.iso_code) + ' · ' +
            escapeHtml(category.name) + ' · ' + escapeHtml(wallet.name),
        };
        opClose();
        // Новая операция должна появиться в отчётах без F5 — как при смене периода.
        reportsCache = {};
        opRenderFlash();
        refreshPeriod();
        return;
      }
      if (r.status === 403 && r.code === 'device_required') {
        finish('Перезайдите, чтобы записывать операции из браузера');
        return;
      }
      if (r.status === 409 && r.code === 'missing_reference') {
        finish(OP_ERROR_TEXT.missing_reference);
        aiLoadAccounts(true).then(function () {
          if (opForm !== f) return;
          if (!opFindIn(opWallets(), f.walletUuid)) f.walletUuid = '';
          if (!opFindIn(opCategories(f.type), f.categoryUuid)) f.categoryUuid = '';
          renderOpDialog(); // заодно показывает f.error
        });
        return;
      }
      if (r.status === 0 || r.status >= 500) {
        finish('Не удалось записать, попробуйте ещё раз');
        return;
      }
      finish(OP_ERROR_TEXT[r.code] || r.code || 'HTTP ' + r.status);
    });
  }

  function wireOpDialog() {
    opForm = null;
    opFlash = null;
    var dlg = opDialogEl();
    var addBtn = document.getElementById('ops-add-btn');
    if (addBtn) addBtn.addEventListener('click', opOpen);
    var flash = document.getElementById('ops-flash');
    if (flash) {
      flash.addEventListener('click', function (ev) {
        if (ev.target.closest('#op-flash-show-btn')) opShowFlashPeriod();
      });
    }
    if (!dlg) return;

    // Esc: нативный cancel закрыл бы окно, но не сбросил бы форму.
    dlg.addEventListener('cancel', function (ev) {
      ev.preventDefault();
      if (!opForm || !opForm.busy) opClose();
    });
    dlg.addEventListener('submit', function (ev) { ev.preventDefault(); });

    dlg.addEventListener('input', function (ev) {
      var f = opForm;
      var t = ev.target;
      if (!f) return;
      if (t.id === 'op-amount') { f.amount = t.value; f.amountTouched = true; }
      else if (t.id === 'op-comment') f.comment = t.value;
      else if (t.id === 'op-date') f.date = t.value;
      else if (t.id === 'op-time') f.time = t.value;
      else return;
      opUpdateState();
    });

    dlg.addEventListener('change', function (ev) {
      var f = opForm;
      var t = ev.target;
      if (!f) return;
      if (t.id === 'op-wallet') {
        f.walletUuid = t.value;
        f.amountTouched = f.amountTouched || !!f.amount; // знаков стало меньше или больше — подсказка по сумме
      } else if (t.id === 'op-category') f.categoryUuid = t.value;
      else return;
      opUpdateState();
    });

    dlg.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter' && ev.target.tagName === 'INPUT') {
        ev.preventDefault();
        opSave();
      }
    });

    dlg.addEventListener('click', function (ev) {
      var el;
      // Клик по самому <dialog> (не по .cur-dialog-body) — по затемнению вокруг окна.
      if (ev.target === dlg) { if (!opForm || !opForm.busy) opClose(); return; }
      if (ev.target.closest('#op-cancel-btn')) { if (!opForm || !opForm.busy) opClose(); return; }
      if (ev.target.closest('#op-save-btn')) { opSave(); return; }
      if ((el = ev.target.closest('[data-op-type]'))) opSetType(el.getAttribute('data-op-type'));
    });
  }

  // --- «ИИ» → «Импорт выписки» (add-ai-statement-import) -------------------
  // Выписка (текст или файл) → импорт в wallet-ai, разбор идёт в фоне и не
  // требует открытой вкладки. Готовый импорт проверяется на экране
  // #/reports/ai/import/<id>: группы строк, правки (автосохранение PATCH rows),
  // запись готовых операций в POST /sync/push пачками по 50 с отметкой
  // /committed после каждой. ИИ сам ничего не пишет.
  //
  // Список опрашивается (D2): раз в 5 с, пока раздел открыт и есть
  // незавершённые импорты, иначе раз в 30 с — ради метки на пункте «ИИ».
  // Таймер останавливается, когда незавершённых нет.
  var ST_FILE_MAX = 5 * 1024 * 1024;
  var ST_FILE_EXT = ['pdf', 'csv', 'txt'];
  var ST_SEEN_KEY = 'aiSeenImports';
  var ST_PROFILE_KEY = 'aiImportProfile';
  var ST_WALLET_KEY = 'aiImportWalletUuid';
  var ST_PAGE = 200;
  var ST_PUSH_BATCH = 50;
  var ST_ACTIVE = ['queued', 'extracting', 'classifying'];
  var ST_GROUPS = [
    ['ready', 'Готово к записи'],
    ['needs_category', 'Нужна категория'],
    ['possible_duplicate', 'Похоже на дубль'],
    ['check', 'Проверьте'],
    ['transfer', 'Переводы'],
    ['exists', 'Уже есть'],
    ['imported', 'Уже импортировано'],
    ['income', 'Доходы'],
    ['ignored', 'Пропускаются всегда'],
    ['unparsed', 'Не разобрано'],
  ];
  var ST_FAILURE_TEXT = {
    no_text: 'в PDF нет текста — похоже, это скан',
    no_operations: 'не нашёл в документе ни одной операции',
    timeout: 'ИИ не успел разобрать часть выписки',
    unavailable: 'ИИ был недоступен слишком долго',
  };
  var ST_CHECK_TEXT = {
    amount_not_in_text: 'сумма не найдена в тексте',
    date_not_in_text: 'дата не найдена в тексте',
    currency_mismatch: 'другая валюта',
  };
  var ST_SOURCE_TEXT = { rule: 'правило', llm: 'ИИ', user: 'вы', manual: 'вы' };
  var ST_PATCH_ERROR = {
    bad_amount: 'Сумма — положительное число, например 1290.50',
    bad_date: 'Дата — не в будущем',
    unknown_category: 'Такой категории больше нет — обновите страницу',
    row_committed: 'Строка уже записана',
    not_ready: 'Импорт ещё не готов',
    bad_line: 'Этой строки в выписке нет',
    unknown_wallet: 'Такого кошелька больше нет — обновите страницу',
    same_wallet: 'Это кошелёк самой выписки — выберите другой',
  };
  var ST_TRANSFER_TEXT = {
    no_flow: 'укажите направление',
    currency_differs: 'кошелёк в другой валюте — такой перевод не записывается',
  };

  var stImports = null; // [] из GET /api/ai/imports; null — ещё не загружен
  var stListError = '';
  var stListNotice = ''; // ответ на «Повторить» в списке
  var stProfiles = null; // [] из GET /api/ai/statement-profiles
  var stPollTimer = null;
  var stForm = null; // см. stNewForm
  var stConfirmDelete = null; // import_id, у которого открыто «Удалить?»
  var stHighlight = null; // import_id, подсвеченный после 429 import_in_progress
  var stRename = null; // {id, name} — открытое переименование своего формата
  var stConfirmProfileDelete = null; // id своего формата под «Удалить?»
  var stRules = stNewRules(); // блок «Правила продавцов»
  var stFlowRules = stNewFlowRules(); // блок «Правила переводов и пропуска»
  var stDetail = null; // экран проверки, см. stShowImport

  function stGetPref(key) {
    try {
      return localStorage.getItem(key) || '';
    } catch (e) {
      return '';
    }
  }

  function stSetPref(key, value) {
    try {
      localStorage.setItem(key, value);
    } catch (e) {
      // не запомнили — в следующий раз будет значение по умолчанию
    }
  }

  // Какие готовые импорты уже открывали в этом браузере (D3) — сервер о
  // «просмотрено» не знает.
  function stSeen() {
    try {
      var v = JSON.parse(localStorage.getItem(ST_SEEN_KEY) || '[]');
      return Array.isArray(v) ? v : [];
    } catch (e) {
      return [];
    }
  }

  function stSaveSeen(list) {
    try {
      localStorage.setItem(ST_SEEN_KEY, JSON.stringify(list));
    } catch (e) {
      // метка вернётся после перезагрузки — не страшно
    }
  }

  function stMarkSeen(id) {
    var seen = stSeen();
    if (seen.indexOf(id) >= 0) return;
    seen.push(id);
    stSaveSeen(seen);
    stUpdateBadge();
  }

  function aiHas(feature) {
    return aiStatus === true && aiFeatures.indexOf(feature) >= 0;
  }

  function stNewForm() {
    return {
      mode: 'text',
      text: '',
      file: null,
      walletUuid: stGetPref(ST_WALLET_KEY),
      profile: stGetPref(ST_PROFILE_KEY) || 'auto',
      error: '',
      busy: false,
    };
  }

  function stReset() {
    clearTimeout(stPollTimer);
    stPollTimer = null;
    if (stDetail) clearTimeout(stDetail.timer);
    stImports = null;
    stListError = '';
    stListNotice = '';
    stProfiles = null;
    stForm = stNewForm();
    stConfirmDelete = null;
    stHighlight = null;
    stRename = null;
    stConfirmProfileDelete = null;
    stRules = stNewRules();
    stFlowRules = stNewFlowRules();
    stDetail = null;
  }

  // JSON-вызов wallet-ai: 401 — экран входа (null), ошибка — Error со
  // status и телом ответа (body.import_id у 429 import_in_progress).
  function stApi(method, url, body) {
    var options = { method: method, credentials: 'include' };
    if (body !== undefined) {
      options.headers = { 'Content-Type': 'application/json' };
      options.body = JSON.stringify(body);
    }
    return apiFetch(url, options).then(function (res) {
      if (res.status === 401) {
        renderLogin();
        return null;
      }
      if (res.status === 204) return {};
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) {
          var err = new Error(data && data.error ? data.error : 'HTTP ' + res.status);
          err.status = res.status;
          err.body = data || {};
          throw err;
        }
        return data;
      });
    });
  }

  function stImportUrl(id) {
    return '/api/ai/imports/' + encodeURIComponent(id);
  }

  // Статус ИИ пришёл: раздел, список, профили и кошельки формы.
  function stOnStatus() {
    stRender();
    if (!aiHas('statement_import')) return;
    stLoadImports();
    stLoadProfiles();
    aiLoadAccounts(false).then(function () {
      stRenderWalletOptions();
      if (stDetail) stRenderDetail();
      else {
        stRenderList();
        stRenderRules(); // пилюлям нужны категории
        stRenderFlowRules();
      }
    }, function () { /* без списка кошельков форма просто остаётся неактивной */ });
  }

  // Каркас раздела: форма, список, «Мои форматы» и «Правила продавцов» — в своих контейнерах,
  // чтобы опрос списка не перерисовывал поле, в котором пользователь пишет.
  function stRender() {
    var root = document.getElementById('st-root');
    if (!root) return;
    var aiRoot = document.getElementById('ai-root');
    if (aiRoot) aiRoot.hidden = !!stDetail;
    if (!aiHas('statement_import')) {
      root.innerHTML = '';
      return;
    }
    if (stDetail) {
      root.innerHTML = '<div id="st-detail"></div>';
      stRenderDetail();
      if (!stDetail.data && !stDetail.loading) stLoadDetail(false);
      return;
    }
    root.innerHTML =
      '<section class="report-section st-section">' +
      '<h2>Импорт выписки</h2>' +
      '<p class="sub st-lead">Выписка банка (PDF с текстом, CSV или скопированный текст) — ИИ разберёт её в фоне, ' +
      'страницу можно закрыть. Потом проверьте операции и запишите их одним действием.</p>' +
      '<div id="st-form"></div>' +
      '<div id="st-list"></div>' +
      '<div id="st-own"></div>' +
      '<div id="st-rules"></div>' +
      '<div id="st-flow-rules"></div>' +
      '</section>';
    stRenderForm();
    stRenderList();
    stRenderOwn();
    stRenderRules();
    stRenderFlowRules();
    stWireSection(root);
  }

  // --- Форма загрузки ---

  function stWalletOptionsHtml(selected) {
    if (!aiAccounts) return '<option value="">Загрузка кошельков…</option>';
    return '<option value="">Выберите кошелёк</option>' + aiAccounts.wallets.map(function (w) {
      return '<option value="' + escapeHtml(w.uuid) + '"' + (w.uuid === selected ? ' selected' : '') +
        (w.icon_sha256 ? ' data-icon="' + escapeHtml(w.icon_sha256) + '"' : '') +
        (w.iso_code ? ' data-sub="' + escapeHtml(w.iso_code) + '"' : '') + '>' + escapeHtml(w.name) + '</option>';
    }).join('');
  }

  function stProfileOptionsHtml(selected) {
    var list = stProfiles || [];
    function opt(id, label) {
      return '<option value="' + escapeHtml(id) + '"' + (id === selected ? ' selected' : '') + '>' + escapeHtml(label) + '</option>';
    }
    var own = list.filter(function (p) { return p.kind === 'own'; });
    return opt('auto', 'Определить автоматически') +
      list.filter(function (p) { return p.kind === 'builtin'; }).map(function (p) { return opt(p.id, p.name); }).join('') +
      (own.length ? '<optgroup label="Мои форматы">' + own.map(function (p) { return opt(p.id, p.name); }).join('') + '</optgroup>' : '') +
      opt('none', 'Без подсказок');
  }

  // Выбор из прошлого раза, которого больше нет (кошелёк в архиве, свой
  // формат удалён), не остаётся выбранным «в никуда».
  function stNormalizeForm() {
    var f = stForm;
    if (aiAccounts && f.walletUuid && !aiFindWallet(f.walletUuid)) f.walletUuid = '';
    if (stProfiles && f.profile !== 'auto' && f.profile !== 'none' &&
        !stProfiles.some(function (p) { return p.id === f.profile; })) {
      f.profile = 'auto';
    }
  }

  function stCanSubmit() {
    var f = stForm;
    return !f.busy && !!aiFindWallet(f.walletUuid) && (f.mode === 'text' ? !!f.text.trim() : !!f.file);
  }

  function stFileSizeText(bytes) {
    if (bytes < 1024 * 1024) return Math.max(1, Math.round(bytes / 1024)) + ' КБ';
    return (bytes / 1024 / 1024).toFixed(1).replace('.', ',') + ' МБ';
  }

  function stRenderForm() {
    var el = document.getElementById('st-form');
    if (!el) return;
    stNormalizeForm();
    var f = stForm;
    var source = f.mode === 'text'
      ? '<textarea id="st-text" rows="6" placeholder="Скопируйте сюда операции из выписки или приложения банка"' +
        (f.busy ? ' disabled' : '') + '>' + escapeHtml(f.text) + '</textarea>'
      : '<div class="st-file-row">' +
        '<label class="btn-chip st-file-btn">Выбрать файл<input type="file" id="st-file" accept=".pdf,.csv,.txt" hidden' +
        (f.busy ? ' disabled' : '') + '></label>' +
        '<span class="st-file-name">' + (f.file ? escapeHtml(f.file.name) + ' · ' + stFileSizeText(f.file.size)
          : 'PDF с текстом, CSV или TXT до 5 МБ') + '</span></div>';
    el.innerHTML =
      '<div class="st-form">' +
      '<div class="st-form-grid">' +
      '<div class="ai-field">Кошелёк' +
      pillSelectHtml('st-wallet', stWalletOptionsHtml(f.walletUuid), { disabled: f.busy }) + '</div>' +
      '<div class="ai-field">Банк или формат' +
      pillSelectHtml('st-profile', stProfileOptionsHtml(f.profile), { disabled: f.busy }) + '</div>' +
      '</div>' +
      '<div class="ops-seg-group st-mode">' +
      '<button type="button" class="ops-seg-btn' + (f.mode === 'text' ? ' active' : '') + '" data-st-mode="text">Вставить текст</button>' +
      '<button type="button" class="ops-seg-btn' + (f.mode === 'file' ? ' active' : '') + '" data-st-mode="file">Загрузить файл</button>' +
      '</div>' +
      source +
      '<p class="err st-form-error"' + (f.error ? '' : ' hidden') + ' id="st-form-error">' + escapeHtml(f.error) + '</p>' +
      '<button type="button" class="btn st-submit" id="st-submit">' + (f.busy ? 'Отправляю…' : 'Разобрать выписку') + '</button>' +
      '</div>';
    stUpdateFormState();
  }

  function stUpdateFormState() {
    var btn = document.getElementById('st-submit');
    if (btn) btn.disabled = !stCanSubmit();
  }

  function stRenderWalletOptions() {
    if (!document.getElementById('st-wallet') || !stForm) return;
    stNormalizeForm();
    pillPickerSetOptions('st-wallet', stWalletOptionsHtml(stForm.walletUuid));
    stUpdateFormState();
  }

  function stRenderProfileOptions() {
    if (!document.getElementById('st-profile') || !stForm) return;
    stNormalizeForm();
    pillPickerSetOptions('st-profile', stProfileOptionsHtml(stForm.profile));
  }

  function stFileProblem(file) {
    var dot = file.name.lastIndexOf('.');
    var ext = dot < 0 ? '' : file.name.slice(dot + 1).toLowerCase();
    if (ST_FILE_EXT.indexOf(ext) < 0) return 'Подходят только PDF, CSV и TXT';
    if (file.size > ST_FILE_MAX) return 'Файл больше 5 МБ — выгрузите выписку за меньший период';
    if (file.size === 0) return 'Файл пустой';
    return '';
  }

  // FileReader → base64 без префикса data:…;base64, (D4).
  function stReadBase64(file) {
    return new Promise(function (resolve, reject) {
      var reader = new FileReader();
      reader.onload = function () {
        var s = String(reader.result);
        resolve(s.slice(s.indexOf(',') + 1));
      };
      reader.onerror = function () {
        var err = new Error('file');
        err.fileRead = true;
        reject(err);
      };
      reader.readAsDataURL(file);
    });
  }

  function stCreateErrorText(err) {
    var code = err.body && err.body.error;
    if (err.fileRead) return 'Не удалось прочитать файл — выберите его ещё раз';
    if (err.status === 429 && code === 'import_in_progress') return 'Уже разбирается другая выписка — дождитесь её или отмените';
    if (err.status === 429) return 'Сейчас разбирается много выписок — попробуйте через несколько минут';
    if (err.status === 413 || code === 'too_large') return 'Выписка слишком большая — выгрузите её за меньший период, например по месяцам';
    if (code === 'unsupported_file') return 'Такой файл не подходит — нужен PDF с текстом, CSV или TXT';
    if (code === 'empty') return 'Выписка пустая — вставьте текст или выберите другой файл';
    if (code === 'bad_base64') return 'Не удалось прочитать файл — выберите его ещё раз';
    if (code === 'unknown_wallet') return 'Кошелёк не найден — выберите другой';
    if (code === 'unknown_profile') return 'Такого формата больше нет — выбрано «Определить автоматически»';
    if (err.status === 503) return 'Импорт выписок сейчас недоступен — попробуйте позже';
    if (err.status === 502) return 'Не удалось проверить кошелёк — попробуйте ещё раз';
    if (!err.status) return 'Не удалось отправить выписку — проверьте соединение';
    return 'Не удалось отправить выписку: ' + (code || 'HTTP ' + err.status);
  }

  function stSubmit() {
    var f = stForm;
    if (!stCanSubmit()) return;
    f.busy = true;
    f.error = '';
    stHighlight = null;
    stRenderForm();
    stRenderList();
    var body = { wallet_uuid: f.walletUuid, profile: f.profile };
    var prepared;
    if (f.mode === 'text') {
      body.text = f.text;
      prepared = Promise.resolve();
    } else {
      prepared = stReadBase64(f.file).then(function (b64) {
        body.file = { name: f.file.name, content_base64: b64 };
      });
    }
    prepared
      .then(function () { return stApi('POST', '/api/ai/imports', body); })
      .then(function (data) {
        if (!data || stForm !== f) return;
        stSetPref(ST_WALLET_KEY, f.walletUuid);
        stSetPref(ST_PROFILE_KEY, f.profile);
        stForm = stNewForm();
        stForm.mode = f.mode;
        stRenderForm();
        stLoadImports();
      })
      .catch(function (err) {
        if (stForm !== f) return;
        f.busy = false;
        f.error = stCreateErrorText(err);
        var code = err.body && err.body.error;
        if (code === 'import_in_progress') stHighlight = err.body.import_id || null;
        if (code === 'unknown_profile') {
          f.profile = 'auto';
          stLoadProfiles();
        }
        stRenderForm();
        stRenderList();
      });
  }

  // --- Список импортов ---

  function stLoadImports() {
    if (!aiHas('statement_import')) return;
    clearTimeout(stPollTimer);
    stPollTimer = null;
    stApi('GET', '/api/ai/imports')
      .then(function (data) {
        if (!data || !document.getElementById('reports-shell')) return;
        stImports = data.imports || [];
        stListError = '';
        // Забытые id (импорт удалён или истёк) из списка «просмотренных» убираем.
        var ids = stImports.map(function (imp) { return imp.import_id; });
        var seen = stSeen();
        var kept = seen.filter(function (id) { return ids.indexOf(id) >= 0; });
        if (kept.length !== seen.length) stSaveSeen(kept);
      }, function (err) {
        stListError = err.status === 503 ? 'Импорт выписок сейчас недоступен' : 'Не удалось загрузить импорты: ' + err.message;
      })
      .then(function () {
        if (!document.getElementById('reports-shell')) return;
        stUpdateBadge();
        stRenderList();
        stSchedulePoll();
      });
  }

  function stSchedulePoll() {
    clearTimeout(stPollTimer);
    stPollTimer = null;
    if (!document.getElementById('reports-shell') || !aiHas('statement_import') || !stImports) return;
    var active = stImports.some(function (imp) { return ST_ACTIVE.indexOf(imp.status) >= 0; });
    if (!active) return;
    var inSection = reportsView === 'ai' && !stDetail;
    stPollTimer = setTimeout(stLoadImports, inSection ? 5000 : 30000);
  }

  // Метка на «ИИ» (и «Ещё» на телефоне): готовые импорты, ещё не открытые здесь.
  function stUpdateBadge() {
    var n = 0;
    if (aiHas('statement_import') && stImports) {
      var seen = stSeen();
      n = stImports.filter(function (imp) {
        return imp.status === 'ready' && seen.indexOf(imp.import_id) < 0;
      }).length;
    }
    [document.querySelector('.nav-item[data-view="ai"]'), document.getElementById('mobile-more-btn')].forEach(function (el) {
      if (!el) return;
      var badge = el.querySelector('.nav-badge');
      if (!n) {
        if (badge) el.removeChild(badge);
        return;
      }
      if (!badge) {
        badge = document.createElement('span');
        badge.className = 'nav-badge';
        el.appendChild(badge);
      }
      badge.textContent = String(n);
      badge.setAttribute('aria-label', 'Готовых выписок: ' + n);
    });
  }

  function stProfileText(imp) {
    if (imp.profile_detect === 'none') return 'Формат не определён — разобрано без подсказок';
    if (imp.profile_detect === 'ambiguous') return 'Похоже на несколько форматов — разобрано без подсказок';
    if (imp.profile && imp.profile.name) {
      return 'Формат: ' + imp.profile.name + (imp.profile.source === 'auto' ? ' (определён автоматически)' : '');
    }
    return '';
  }

  function stStatusText(imp) {
    var p = imp.progress || {};
    var c = imp.counts || {};
    var active = ST_ACTIVE.indexOf(imp.status) >= 0;
    var s;
    if (active && imp.paused_since) s = 'ИИ недоступен — разбор на паузе';
    else if (imp.status === 'queued') s = 'в очереди';
    else if (imp.status === 'extracting') s = p.total ? 'разбираю ' + p.done + ' из ' + p.total : 'разбираю';
    else if (imp.status === 'classifying') s = 'подбираю категории';
    else if (imp.status === 'ready') {
      var rows = c.rows || 0;
      s = 'готово: ' + rows + ' ' + pluralRu(rows, ['операция', 'операции', 'операций']);
      if (c.committed) s += ' · записано ' + c.committed;
    } else if (imp.status === 'done') s = 'записано ' + (c.committed || 0);
    else if (imp.status === 'failed') s = 'ошибка: ' + (ST_FAILURE_TEXT[imp.failure] || 'разбор не удался');
    else s = 'отменён';
    var expires = Date.parse(imp.expires_at);
    if (!active && !isNaN(expires) && expires - Date.now() < 14 * 86400000) {
      s += ' · удалится ' + formatDate(isoDate(new Date(expires)));
    }
    return s;
  }

  function stCreatedText(iso) {
    var t = Date.parse(iso);
    if (isNaN(t)) return '';
    var d = new Date(t);
    return formatDate(isoDate(d)) + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes());
  }

  function stImportRowHtml(imp) {
    var id = imp.import_id;
    var active = ST_ACTIVE.indexOf(imp.status) >= 0;
    var wallet = aiFindWallet(imp.wallet_uuid);
    var p = imp.progress;
    var bar = imp.status === 'extracting' && p && p.total > 0
      ? '<div class="st-progress"><span style="width:' + Math.round(100 * p.done / p.total) + '%"></span></div>' : '';
    var meta = [wallet ? wallet.name : '', stCreatedText(imp.created_at)].filter(Boolean).join(' · ');
    var profile = stProfileText(imp);
    var fresh = imp.status === 'ready' && stSeen().indexOf(id) < 0;
    var actions;
    if (stConfirmDelete === id) {
      actions = '<span class="st-confirm-text">' + (active ? 'Отменить разбор?' : 'Удалить импорт?') + '</span>' +
        '<button type="button" class="btn-chip access-danger" data-st-del-yes="' + escapeHtml(id) + '">' +
        (active ? 'Да, отменить' : 'Да, удалить') + '</button>' +
        '<button type="button" class="btn-chip" data-st-del-no>Нет</button>';
    } else {
      actions =
        (imp.status === 'ready' || imp.status === 'done'
          ? '<button type="button" class="btn-chip st-open-btn" data-st-open="' + escapeHtml(id) + '">' +
            (imp.status === 'ready' ? 'Проверить' : 'Открыть') + '</button>' : '') +
        (imp.status === 'failed' && (imp.failure === 'timeout' || imp.failure === 'unavailable')
          ? '<button type="button" class="btn-chip" data-st-retry="' + escapeHtml(id) + '">Повторить</button>' : '') +
        '<button type="button" class="btn-chip" data-st-del="' + escapeHtml(id) + '">' + (active ? 'Отменить' : 'Удалить') + '</button>';
    }
    return '<div class="st-import' + (stHighlight === id ? ' highlight' : '') + (fresh ? ' fresh' : '') + '">' +
      '<div class="st-import-main">' +
      '<div class="st-import-name">' + escapeHtml(imp.source_name || 'Текст') + '</div>' +
      '<div class="st-import-meta">' + escapeHtml(meta) + '</div>' +
      (profile ? '<div class="st-import-meta">' + escapeHtml(profile) + '</div>' : '') +
      '<div class="st-import-status st-status-' + escapeHtml(imp.status) + '">' + escapeHtml(stStatusText(imp)) + '</div>' +
      bar +
      '</div>' +
      '<div class="st-import-actions">' + actions + '</div>' +
      '</div>';
  }

  function stRenderList() {
    var el = document.getElementById('st-list');
    if (!el) return;
    var html = '<h3 class="st-list-title">Загруженные выписки</h3>';
    if (stListNotice) html += '<p class="err">' + escapeHtml(stListNotice) + '</p>';
    if (stListError) html += '<p class="err">' + escapeHtml(stListError) + '</p>';
    if (!stImports) html += stListError ? '' : '<p class="sub">Загрузка…</p>';
    else if (!stImports.length) html += '<p class="sub">Пока ни одной выписки.</p>';
    else html += '<div class="st-imports">' + stImports.map(stImportRowHtml).join('') + '</div>';
    el.innerHTML = html;
  }

  function stDeleteImport(id) {
    stConfirmDelete = null;
    stApi('DELETE', stImportUrl(id))
      .then(function () {}, function (err) {
        if (err.status !== 404) stListNotice = 'Не удалось удалить: ' + err.message;
      })
      .then(function () {
        if (stImports) stImports = stImports.filter(function (imp) { return imp.import_id !== id; });
        if (stHighlight === id) stHighlight = null;
        stUpdateBadge();
        stRenderList();
        stLoadImports();
      });
  }

  function stRetryImport(id) {
    stListNotice = '';
    stApi('POST', stImportUrl(id) + '/retry')
      .then(function () {}, function (err) {
        var code = err.body && err.body.error;
        stListNotice = code === 'import_in_progress' ? 'Уже разбирается другая выписка — дождитесь её или отмените'
          : 'Не удалось продолжить разбор: ' + err.message;
      })
      .then(stLoadImports);
  }

  // --- Мои форматы ---

  function stLoadProfiles() {
    stApi('GET', '/api/ai/statement-profiles').then(function (data) {
      if (!data) return;
      stProfiles = data.profiles || [];
      stRenderProfileOptions();
      stRenderOwn();
    }, function () {
      stProfiles = stProfiles || [];
    });
  }

  function stRenderOwn() {
    var el = document.getElementById('st-own');
    if (!el) return;
    var own = (stProfiles || []).filter(function (p) { return p.kind === 'own'; });
    if (!own.length) {
      el.innerHTML = '';
      return;
    }
    var details = el.querySelector('details');
    var open = (details && details.open) || !!stRename || !!stConfirmProfileDelete;
    el.innerHTML =
      '<details class="st-own"' + (open ? ' open' : '') + '>' +
      '<summary>Мои форматы · ' + own.length + '</summary>' +
      own.map(function (p) {
        var actions;
        var name = '<span class="st-own-name">' + escapeHtml(p.name) + '</span>';
        if (stRename && stRename.id === p.id) {
          name = '<input type="text" class="st-own-input" id="st-own-input" maxlength="100" value="' + escapeHtml(stRename.name) + '">';
          actions = '<button type="button" class="btn-chip" data-own-save>Сохранить</button>' +
            '<button type="button" class="btn-chip" data-own-cancel>Отмена</button>';
        } else if (stConfirmProfileDelete === p.id) {
          actions = '<span class="st-confirm-text">Удалить формат вместе с примерами?</span>' +
            '<button type="button" class="btn-chip access-danger" data-own-del-yes="' + escapeHtml(p.id) + '">Да, удалить</button>' +
            '<button type="button" class="btn-chip" data-own-cancel>Нет</button>';
        } else {
          actions = '<button type="button" class="btn-chip" data-own-rename="' + escapeHtml(p.id) + '">Переименовать</button>' +
            '<button type="button" class="btn-chip" data-own-del="' + escapeHtml(p.id) + '">Удалить</button>';
        }
        var n = p.examples || 0;
        return '<div class="st-own-row">' + name +
          '<span class="st-own-meta">' + n + ' ' + pluralRu(n, ['пример', 'примера', 'примеров']) + '</span>' +
          '<span class="st-own-actions">' + actions + '</span></div>';
      }).join('') +
      '<p class="sub st-own-hint">Свой формат появляется, когда вы исправляете сумму, дату или направление строки: ' +
      'исправленные строки становятся примерами для следующих выписок того же формата.</p>' +
      '</details>';
    var input = document.getElementById('st-own-input');
    if (input) {
      input.focus();
      input.addEventListener('input', function () { stRename.name = input.value; });
      input.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') stSaveRename();
        if (ev.key === 'Escape') {
          stRename = null;
          stRenderOwn();
        }
      });
    }
  }

  function stSaveRename() {
    var r = stRename;
    if (!r || !r.name.trim()) return;
    stApi('PATCH', '/api/ai/statement-profiles/' + encodeURIComponent(r.id), { name: r.name.trim() })
      .then(function () {
        stRename = null;
        stLoadProfiles();
      }, function (err) {
        stRename = null;
        stListNotice = 'Не удалось переименовать формат: ' + err.message;
        stRenderList();
        stRenderOwn();
      });
  }

  function stDeleteProfile(id) {
    stConfirmProfileDelete = null;
    stApi('DELETE', '/api/ai/statement-profiles/' + encodeURIComponent(id))
      .then(function () {}, function (err) {
        if (err.status !== 404) {
          stListNotice = 'Не удалось удалить формат: ' + err.message;
          stRenderList();
        }
      })
      .then(stLoadProfiles);
  }

  // --- Правила продавцов (change merchant-rules-screen) ---
  //
  // stRules: {open, q, items — null, пока не загружены; cursor — следующая
  //   страница; loading, failed; total — «12» или «100+» без учёта поиска;
  //   seq — номер запроса списка (поздний ответ на старый поиск не нужен);
  //   saving, errors — по id; confirm — id под «Удалить правило?»; scroll —
  //   прокрутить к блоку; form — {pattern, category, busy, note, error}}
  // Каркас (поиск, форма) рисуется отдельно от списка — фокус не теряется.

  function stNewRules() {
    return {
      open: false, q: '', items: null, cursor: null, loading: false, failed: false, total: '', seq: 0,
      saving: {}, errors: {}, confirm: null, scroll: false, timer: null,
      form: { pattern: '', category: '', busy: false, note: '', error: '' },
    };
  }

  function stRuleUrl(id) {
    return '/api/ai/merchant-rules' + (id ? '/' + encodeURIComponent(id) : '');
  }

  function stRuleErrorText(err) {
    var code = err.body && err.body.error;
    if (code === 'unknown_category') return ST_PATCH_ERROR.unknown_category;
    if (code === 'bad_pattern') return 'Введите название продавца — буквами, до 200 знаков';
    if (err.status === 404) return 'Этого правила уже нет — обновите страницу';
    if (!err.status) return 'Нет связи — попробуйте ещё раз';
    return 'Не удалось сохранить — попробуйте ещё раз';
  }

  function stLoadRules(more) {
    var s = stRules;
    var seq = ++s.seq;
    s.loading = true;
    s.failed = false;
    if (!more) s.cursor = null;
    stRenderRulesList();
    var q = s.q.trim();
    var params = [];
    if (q) params.push('q=' + encodeURIComponent(q));
    if (more && s.cursor) params.push('cursor=' + encodeURIComponent(s.cursor));
    stApi('GET', stRuleUrl() + (params.length ? '?' + params.join('&') : '')).then(function (data) {
      if (!data || s !== stRules || seq !== s.seq) return;
      s.loading = false;
      s.items = (more && s.items ? s.items : []).concat(data.rules || []);
      s.cursor = data.next_cursor || null;
      if (!q) s.total = s.items.length + (s.cursor ? '+' : '');
      stRenderRulesList();
    }, function () {
      if (s !== stRules || seq !== s.seq) return;
      s.loading = false;
      s.failed = true;
      stRenderRulesList();
    });
  }

  function stRuleCategoryItems(empty) {
    return [{ value: '', label: empty, placeholder: true }].concat((aiAccounts ? aiAccounts.categories : []).map(function (c) {
      return { value: c.uuid, label: c.name, icon: c.icon_sha256 || '' };
    }));
  }

  function stRenderRules() {
    var el = document.getElementById('st-rules');
    if (!el) return;
    var s = stRules;
    var f = s.form;
    el.innerHTML =
      '<details class="st-own st-rules"' + (s.open ? ' open' : '') + '>' +
      '<summary id="st-rules-title"></summary>' +
      '<p class="sub st-own-hint">Категория, которую вы выбрали в разборе выписки, запоминается за продавцом и ставится сама ' +
      'в следующих выписках. Готовые импорты правка правил не меняет.</p>' +
      '<div class="st-rule-add">' +
      '<input type="text" class="st-own-input" id="st-rule-pattern" maxlength="200" placeholder="Продавец, например VOLI" ' +
      'aria-label="Продавец нового правила" autocomplete="off" value="' + escapeHtml(f.pattern) + '">' +
      pillPickerHtml('st-rule-category', stRuleCategoryItems('Выберите категорию'), f.category, { ariaLabel: 'Категория нового правила' }) +
      '<button type="button" class="btn-chip" id="st-rule-add">Добавить</button>' +
      '<span class="st-rule-note" id="st-rule-note" role="status"></span></div>' +
      '<input type="search" class="st-search" id="st-rules-q" placeholder="Поиск по продавцу" aria-label="Поиск по продавцу" ' +
      'autocomplete="off" value="' + escapeHtml(s.q) + '">' +
      '<div id="st-rules-list"></div>' +
      '</details>';
    el.querySelector('details').addEventListener('toggle', function () {
      s.open = this.open;
      if (s.open && !s.items && !s.loading) stLoadRules(false);
    });
    stRenderRulesForm();
    stRenderRulesList();
    if (s.open && !s.items && !s.loading && !s.failed) stLoadRules(false);
    if (s.scroll) {
      s.scroll = false;
      el.scrollIntoView({ block: 'start' });
    }
  }

  function stRenderRulesForm() {
    var btn = document.getElementById('st-rule-add');
    if (!btn) return;
    var f = stRules.form;
    btn.disabled = f.busy || !f.pattern.trim() || !f.category;
    var note = document.getElementById('st-rule-note');
    note.textContent = f.error || f.note;
    note.classList.toggle('err', !!f.error);
  }

  function stRuleRowHtml(r) {
    var s = stRules;
    var gone = !aiFindCategory(r.category_uuid);
    var actions = s.confirm === r.id
      ? '<span class="st-confirm-text">Удалить правило? Новые выписки с этим продавцом снова пойдут через ИИ</span>' +
        '<button type="button" class="btn-chip access-danger" data-rule-del-yes="' + escapeHtml(r.id) + '">Да, удалить</button>' +
        '<button type="button" class="btn-chip" data-rule-del-no>Нет</button>'
      : '<button type="button" class="btn-chip" data-rule-del="' + escapeHtml(r.id) + '"' + (s.saving[r.id] ? ' disabled' : '') +
        ' aria-label="Удалить правило ' + escapeHtml(r.pattern) + '">Удалить</button>';
    return '<div class="st-rule-row" data-rule="' + escapeHtml(r.id) + '">' +
      '<span class="st-own-name">' + escapeHtml(r.pattern) + '</span>' +
      '<span class="st-rule-cat">' +
      pillPickerHtml('st-rule-' + r.id, stRuleCategoryItems('Выберите категорию'), gone ? '' : r.category_uuid, {
        compact: true, disabled: !!s.saving[r.id], ariaLabel: 'Категория продавца ' + r.pattern, attrs: ' data-rule-cat',
      }) +
      (gone ? '<span class="st-own-meta">категория удалена</span>' : '') + '</span>' +
      '<span class="st-own-actions">' + actions + '</span>' +
      (s.errors[r.id] ? '<span class="st-row-error">' + escapeHtml(s.errors[r.id]) + '</span>' : '') +
      '</div>';
  }

  function stRenderRulesList() {
    var el = document.getElementById('st-rules-list');
    if (!el) return;
    var s = stRules;
    document.getElementById('st-rules-title').textContent = 'Правила продавцов' + (s.total !== '' ? ' · ' + s.total : '');
    if (s.failed) {
      el.innerHTML = '<p class="err">Сервис правил недоступен</p><button type="button" class="btn-chip" data-rules-retry>Повторить</button>';
      return;
    }
    // Без справочника любая категория выглядела бы удалённой.
    if (!s.items || !aiAccounts) {
      el.innerHTML = '<p class="sub">Загрузка…</p>';
      return;
    }
    if (!s.items.length) {
      el.innerHTML = '<p class="sub">' + (s.loading ? 'Загрузка…' : s.q.trim() ? 'Ничего не найдено'
        : 'Правил пока нет — они появятся, когда вы выберете категорию в разборе выписки') + '</p>';
      return;
    }
    el.innerHTML = s.items.map(stRuleRowHtml).join('') +
      (s.cursor ? '<button type="button" class="btn-chip st-rules-more" data-rules-more' + (s.loading ? ' disabled' : '') + '>' +
        'Показать ещё</button>' : '');
  }

  function stRulesCount(delta) {
    var s = stRules;
    if (typeof s.total === 'number' || /^\d+$/.test(s.total)) s.total = String(Number(s.total) + delta);
  }

  function stChangeRule(id, category) {
    var s = stRules;
    if (!category || s.saving[id]) return stRenderRulesList();
    s.saving[id] = true;
    delete s.errors[id];
    stRenderRulesList();
    stApi('PATCH', stRuleUrl(id), { category_uuid: category }).then(function (data) {
      if (!data) return;
      (s.items || []).forEach(function (r) { if (r.id === id) r.category_uuid = data.category_uuid; });
    }, function (err) {
      s.errors[id] = stRuleErrorText(err); // значение в items прежнее — пилюля вернётся сама
    }).then(function () {
      delete s.saving[id];
      if (s === stRules) stRenderRulesList();
    });
  }

  function stDeleteRule(id) {
    var s = stRules;
    s.confirm = null;
    s.saving[id] = true;
    delete s.errors[id];
    stRenderRulesList();
    stApi('DELETE', stRuleUrl(id)).then(function (data) { return !!data; }, function (err) {
      if (err.status === 404) return true; // удалили в другой вкладке
      s.errors[id] = stRuleErrorText(err);
      return false;
    }).then(function (gone) {
      delete s.saving[id];
      if (gone && s.items) {
        s.items = s.items.filter(function (r) { return r.id !== id; });
        stRulesCount(-1);
      }
      if (s === stRules) stRenderRulesList();
    });
  }

  function stAddRule() {
    var s = stRules;
    var f = s.form;
    if (f.busy || !f.pattern.trim() || !f.category) return;
    f.busy = true;
    f.note = '';
    f.error = '';
    stRenderRulesForm();
    var known = (s.items || []).map(function (r) { return r.id; });
    // 201 или 200 — stApi статус не отдаёт, поэтому запрос напрямую.
    apiFetch(stRuleUrl(), {
      method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pattern: f.pattern.trim(), category_uuid: f.category }),
    }).then(function (res) {
      if (res.status === 401) {
        renderLogin();
        return;
      }
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) {
          var err = new Error('HTTP ' + res.status);
          err.status = res.status;
          err.body = data;
          throw err;
        }
        var created = res.status === 201;
        s.items = [data].concat((s.items || []).filter(function (r) { return r.id !== data.id; }));
        if (created && known.indexOf(data.id) < 0) stRulesCount(1);
        s.form = f = { pattern: '', category: '', busy: false, note: (created ? 'Добавлено: ' : 'Обновлено: ') + data.pattern, error: '' };
        if (s !== stRules) return;
        var input = document.getElementById('st-rule-pattern');
        if (input) input.value = '';
        pillPickerSetValue('st-rule-category', '');
        stRenderRulesList();
      });
    }).catch(function (err) {
      f.error = stRuleErrorText(err);
    }).then(function () {
      f.busy = false;
      if (s === stRules) stRenderRulesForm();
    });
  }

  function stSearchRules(q) {
    var s = stRules;
    s.q = q;
    clearTimeout(s.timer);
    s.timer = setTimeout(function () { if (s === stRules) stLoadRules(false); }, 300);
  }

  // Из строки проверки: «правило» → блок с этим продавцом.
  function stOpenRule(pattern) {
    stRules = stNewRules();
    stFlowRules = stNewFlowRules();
    stRules.open = true;
    stRules.scroll = true;
    stRules.q = pattern;
    stBackToList();
  }

  // --- «Правила переводов и пропуска» (GET /api/ai/statement-rules) ---
  // Отдельно от продавцов: у тех постраничный список, смена категории и создание.

  function stNewFlowRules() {
    return { open: false, items: null, loading: false, failed: false, confirm: null, busy: {}, errors: {} };
  }

  function stLoadFlowRules() {
    var s = stFlowRules;
    if (s.loading) return;
    s.loading = true;
    s.failed = false;
    stRenderFlowList();
    stApi('GET', '/api/ai/statement-rules').then(function (data) {
      s.loading = false;
      if (data) s.items = (data.rules || []).filter(function (r) { return r.action !== 'category'; });
      if (s === stFlowRules) stRenderFlowList();
    }, function () {
      s.loading = false;
      s.failed = true;
      if (s === stFlowRules) stRenderFlowList();
    });
  }

  function stRenderFlowRules() {
    var el = document.getElementById('st-flow-rules');
    if (!el) return;
    var s = stFlowRules;
    el.innerHTML = '<details class="st-own"' + (s.open ? ' open' : '') + '>' +
      '<summary id="st-flow-title"></summary>' +
      '<p class="sub st-own-hint">Кошелёк перевода и «Всегда пропускать» запоминаются и действуют в следующих выписках.</p>' +
      '<div id="st-flow-list"></div></details>';
    el.querySelector('details').addEventListener('toggle', function () {
      s.open = this.open;
      if (s.open && !s.items) stLoadFlowRules();
    });
    stRenderFlowList();
    if (s.open && !s.items && !s.failed) stLoadFlowRules();
  }

  function stFlowKeyText(r) {
    if (r.key_kind === 'ref') return 'номер …' + r.key;
    return r.key_kind === 'type' ? 'тип «' + r.key + '»' : r.key;
  }

  function stFlowRowHtml(r) {
    var s = stFlowRules;
    var wallet = r.action === 'transfer' ? aiFindWallet(r.wallet_uuid) : null;
    var id = escapeHtml(r.id);
    return '<div class="st-own-row" data-flow-rule="' + id + '">' +
      '<span class="st-own-name">' + escapeHtml(stFlowKeyText(r)) + '</span>' +
      '<span class="st-own-meta">' + (r.action === 'ignore' ? 'всегда пропускать'
        : 'перевод ↔ ' + (wallet ? escapeHtml(wallet.name) : 'кошелька больше нет')) + '</span>' +
      '<span class="st-own-actions">' + (s.confirm === r.id
        ? '<span class="st-confirm-text">Удалить правило? Готовые импорты не изменятся</span>' +
          '<button type="button" class="btn-chip access-danger" data-flow-del-yes="' + id + '">Да, удалить</button>' +
          '<button type="button" class="btn-chip" data-flow-del-no>Нет</button>'
        : '<button type="button" class="btn-chip" data-flow-del="' + id + '"' + (s.busy[r.id] ? ' disabled' : '') +
          ' aria-label="Удалить правило ' + escapeHtml(stFlowKeyText(r)) + '">Удалить</button>') + '</span>' +
      (s.errors[r.id] ? '<span class="st-row-error">' + escapeHtml(s.errors[r.id]) + '</span>' : '') + '</div>';
  }

  function stRenderFlowList() {
    var el = document.getElementById('st-flow-list');
    if (!el) return;
    var s = stFlowRules;
    document.getElementById('st-flow-title').textContent = 'Правила переводов и пропуска' + (s.items ? ' · ' + s.items.length : '');
    if (s.failed) {
      el.innerHTML = '<p class="err">Сервис правил недоступен</p><button type="button" class="btn-chip" data-flow-retry>Повторить</button>';
    } else if (!s.items || !aiAccounts) {
      el.innerHTML = '<p class="sub">Загрузка…</p>';
    } else {
      el.innerHTML = s.items.map(stFlowRowHtml).join('') ||
        '<p class="sub">Правил пока нет — они появятся, когда вы выберете кошелёк перевода или нажмёте «Всегда пропускать»</p>';
    }
  }

  function stDeleteFlowRule(id) {
    var s = stFlowRules;
    s.confirm = null;
    s.busy[id] = true;
    delete s.errors[id];
    stRenderFlowList();
    stApi('DELETE', '/api/ai/statement-rules/' + encodeURIComponent(id)).then(function (data) { return !!data; }, function (err) {
      if (err.status === 404) return true; // удалили в другой вкладке
      s.errors[id] = stRuleErrorText(err);
      return false;
    }).then(function (gone) {
      delete s.busy[id];
      if (gone && s.items) s.items = s.items.filter(function (r) { return r.id !== id; });
      if (s === stFlowRules) stRenderFlowList();
    });
  }

  // Делегирование на весь раздел: контейнеры перерисовываются, а обработчики
  // остаются на корне (#st-root живёт, пока открыты «Отчёты»).
  function stWireSection(root) {
    if (root.getAttribute('data-wired') === 'list') return;
    root.setAttribute('data-wired', 'list');
    root.addEventListener('input', function (ev) {
      if (stDetail || !stForm) return;
      if (ev.target.id === 'st-text') {
        stForm.text = ev.target.value;
        stUpdateFormState();
      } else if (ev.target.id === 'st-rules-q') stSearchRules(ev.target.value);
      else if (ev.target.id === 'st-rule-pattern') {
        stRules.form.pattern = ev.target.value;
        stRules.form.note = '';
        stRules.form.error = '';
        stRenderRulesForm();
      }
    });
    root.addEventListener('keydown', function (ev) {
      if (!stDetail && ev.key === 'Enter' && ev.target.id === 'st-rule-pattern') stAddRule();
    });
    root.addEventListener('change', function (ev) {
      if (stDetail || !stForm) return;
      var t = ev.target;
      if (t.hasAttribute('data-rule-cat')) return stChangeRule(t.closest('[data-rule]').getAttribute('data-rule'), t.value);
      if (t.id === 'st-rule-category') {
        stRules.form.category = t.value;
        return stRenderRulesForm();
      }
      if (t.id === 'st-wallet') stForm.walletUuid = t.value;
      else if (t.id === 'st-profile') {
        stForm.profile = t.value;
        stSetPref(ST_PROFILE_KEY, t.value);
      } else if (t.id === 'st-file') {
        var file = t.files && t.files[0];
        if (!file) return;
        var problem = stFileProblem(file);
        stForm.file = problem ? null : file;
        stForm.error = problem;
        stRenderForm();
        return;
      } else return;
      stUpdateFormState();
    });
    root.addEventListener('click', function (ev) {
      if (stDetail) return;
      var t = ev.target.closest('button');
      if (!t) return;
      var mode = t.getAttribute('data-st-mode');
      if (mode) {
        stForm.mode = mode;
        stForm.error = '';
        stRenderForm();
        return;
      }
      if (t.id === 'st-submit') return stSubmit();
      if (t.hasAttribute('data-st-open')) return stOpenImport(t.getAttribute('data-st-open'));
      if (t.hasAttribute('data-st-retry')) return stRetryImport(t.getAttribute('data-st-retry'));
      if (t.hasAttribute('data-st-del')) {
        stConfirmDelete = t.getAttribute('data-st-del');
        return stRenderList();
      }
      if (t.hasAttribute('data-st-del-no')) {
        stConfirmDelete = null;
        return stRenderList();
      }
      if (t.hasAttribute('data-st-del-yes')) return stDeleteImport(t.getAttribute('data-st-del-yes'));
      if (t.hasAttribute('data-own-rename')) {
        var id = t.getAttribute('data-own-rename');
        var p = (stProfiles || []).filter(function (x) { return x.id === id; })[0];
        stRename = { id: id, name: p ? p.name : '' };
        stConfirmProfileDelete = null;
        return stRenderOwn();
      }
      if (t.hasAttribute('data-own-save')) return stSaveRename();
      if (t.hasAttribute('data-own-cancel')) {
        stRename = null;
        stConfirmProfileDelete = null;
        return stRenderOwn();
      }
      if (t.hasAttribute('data-own-del')) {
        stConfirmProfileDelete = t.getAttribute('data-own-del');
        stRename = null;
        return stRenderOwn();
      }
      if (t.hasAttribute('data-own-del-yes')) return stDeleteProfile(t.getAttribute('data-own-del-yes'));
      if (t.id === 'st-rule-add') return stAddRule();
      if (t.hasAttribute('data-rules-retry')) return stLoadRules(false);
      if (t.hasAttribute('data-rules-more')) return stLoadRules(true);
      if (t.hasAttribute('data-rule-del')) {
        stRules.confirm = t.getAttribute('data-rule-del');
        return stRenderRulesList();
      }
      if (t.hasAttribute('data-rule-del-no')) {
        stRules.confirm = null;
        return stRenderRulesList();
      }
      if (t.hasAttribute('data-rule-del-yes')) return stDeleteRule(t.getAttribute('data-rule-del-yes'));
      if (t.hasAttribute('data-flow-retry')) return stLoadFlowRules();
      if (t.hasAttribute('data-flow-del')) {
        stFlowRules.confirm = t.getAttribute('data-flow-del');
        return stRenderFlowList();
      }
      if (t.hasAttribute('data-flow-del-no')) {
        stFlowRules.confirm = null;
        return stRenderFlowList();
      }
      if (t.hasAttribute('data-flow-del-yes')) return stDeleteFlowRule(t.getAttribute('data-flow-del-yes'));
    });
  }

  // --- Экран проверки (#/reports/ai/import/<id>, D1) ---
  //
  // stDetail: {id, data — ответ GET /imports/{id}, error, loading, timer,
  //   q — поиск, groups — {группа: выбрана}, selected — {row_id: true},
  //   limit — порция строк, saving — {row_id: правок в полёте},
  //   rowError — {row_id: {field, message}}, srcOpen — {row_id: true},
  //   queue — Promise последней правки (правки идут по одной, D5),
  //   rendered — что нарисовано в таблице, addLine — форма «Добавить как
  //   операцию», confirmWrite, write — {done, total, busy, error}, doneLine}

  function stShowImport(id) {
    if (stDetail && stDetail.id === id) return;
    if (stDetail) clearTimeout(stDetail.timer);
    stDetail = id ? {
      id: id,
      data: null,
      error: '',
      loading: false,
      timer: null,
      q: '',
      groups: { ready: true, needs_category: true, possible_duplicate: true, check: true, transfer: true },
      sort: { key: 'date', dir: 1 },
      selected: {},
      limit: ST_PAGE,
      saving: {},
      rowError: {},
      srcOpen: {},
      queue: Promise.resolve(),
      rendered: null,
      addLine: null,
      confirmWrite: false,
      write: null,
      doneLine: '',
    } : null;
    stRules.items = null; // в проверке правила могли появиться
    stFlowRules.items = null;
    stRender();
    if (!stDetail) stLoadImports();
  }

  // «Проверить» в списке — переход с записью в истории (и «← Назад», и
  // браузерное «Назад» возвращают к списку).
  function stOpenImport(id) {
    pushReportsHistory();
    stShowImport(id);
    pushReportsUrlState('ai');
    window.scrollTo(0, 0);
  }

  function stBackToList() {
    var top = reportsHistory[reportsHistory.length - 1];
    if (top && top.view === 'ai' && !top.aiImport) {
      goReportsBack();
      return;
    }
    stShowImport(null);
    pushReportsUrlState('ai');
  }

  function stLoadDetail(reconcile) {
    var d = stDetail;
    if (!d || !aiHas('statement_import')) return;
    clearTimeout(d.timer);
    d.loading = true;
    stApi('GET', stImportUrl(d.id) + (reconcile ? '?reconcile=1' : ''))
      .then(function (data) {
        if (stDetail !== d || !data) return;
        d.loading = false;
        d.error = '';
        d.data = data;
        if (data.status === 'ready' || data.status === 'done') stMarkSeen(d.id);
        stRenderDetail();
        if (ST_ACTIVE.indexOf(data.status) >= 0) {
          d.timer = setTimeout(function () { if (stDetail === d) stLoadDetail(false); }, 5000);
        }
      }, function (err) {
        if (stDetail !== d) return;
        d.loading = false;
        d.error = err.status === 404 ? 'Импорт не найден — он удалён или истёк' : 'Не удалось загрузить импорт: ' + err.message;
        stRenderDetail();
      });
  }

  function stWallet(d) {
    return d.data ? aiFindWallet(d.data.wallet_uuid) : null;
  }

  function stSymbol(d) {
    var w = stWallet(d);
    return w ? (w.symbol || w.iso_code) : '';
  }

  function stGroupIndex(g) {
    for (var i = 0; i < ST_GROUPS.length; i++) if (ST_GROUPS[i][0] === g) return i;
    return ST_GROUPS.length;
  }

  function stVisibleRows(d) {
    var q = d.q.trim().toLowerCase();
    var rows = (d.data.rows || []).filter(function (r) {
      if (!d.groups[r.group]) return false;
      if (!q) return true;
      return (r.description || '').toLowerCase().indexOf(q) >= 0 || (r.comment || '').toLowerCase().indexOf(q) >= 0;
    });
    // Порядок как в выписке: по дате (по умолчанию) или по колонке, выбранной
    // кликом по заголовку. Группы — это фильтр-чипы, порядок строк они не
    // задают. Равные значения — в порядке ответа сервера (стабильно).
    var s = d.sort || { key: 'date', dir: 1 };
    function val(r) {
      if (s.key === 'amount') return parseFloat(r.amount) || 0;
      if (s.key === 'description') return (r.description || '').toLowerCase();
      return r.date || '';
    }
    return rows.map(function (r, i) { return { r: r, i: i, v: val(r) }; }).sort(function (a, b) {
      if (a.v !== b.v) return (a.v < b.v ? -1 : 1) * s.dir;
      return a.i - b.i;
    }).map(function (x) { return x.r; });
  }

  // Стрелка и aria-sort у заголовков колонок по текущей сортировке.
  function stRenderSortHead() {
    var d = stDetail;
    var head = document.querySelector('.st-head');
    if (!d || !head) return;
    Array.prototype.forEach.call(head.querySelectorAll('[data-sort]'), function (b) {
      var on = b.getAttribute('data-sort') === d.sort.key;
      b.setAttribute('aria-sort', on ? (d.sort.dir > 0 ? 'ascending' : 'descending') : 'none');
      b.querySelector('.st-sort-arrow').textContent = on ? (d.sort.dir > 0 ? '↑' : '↓') : '';
    });
  }

  function stSortBtn(key, label) {
    return '<button type="button" class="st-sort" data-sort="' + key + '" aria-sort="none">' + label +
      '<span class="st-sort-arrow" aria-hidden="true"></span></button>';
  }

  function stVisibleUnparsed(d) {
    if (!d.groups.unparsed) return [];
    var q = d.q.trim().toLowerCase();
    return (d.data.unparsed || []).filter(function (u) { return !q || u.text.toLowerCase().indexOf(q) >= 0; });
  }

  // По строке ещё можно что-то решить: импорт ready, строка не записана.
  function stRowOpen(d, r) {
    return d.data.status === 'ready' && !r.committed;
  }

  // Строку можно править и выбирать: это расход или перевод, который не пропускается всегда.
  function stRowEditable(d, r) {
    return stRowOpen(d, r) && r.dir !== 'income' && r.group !== 'ignored';
  }

  // Направление и второй кошелёк вместо категории.
  function stTransferHtml(d, r, editable, err) {
    function flow(value, label) {
      var on = r.flow === value;
      return '<button type="button" class="btn-chip st-flow' + (on ? ' active' : '') + '" data-flow="' + value + '" aria-pressed="' + on +
        '"' + (editable ? '' : ' disabled') + '>' + label + '</button>';
    }
    var own = d.data.wallet_uuid;
    var wallets = (aiAccounts ? aiAccounts.wallets : []).filter(function (w) { return w.uuid !== own; });
    var known = false;
    var options = wallets.map(function (w) {
      if (w.uuid === r.counter_wallet_uuid) known = true;
      return '<option value="' + escapeHtml(w.uuid) + '"' + (w.uuid === r.counter_wallet_uuid ? ' selected' : '') +
        (w.icon_sha256 ? ' data-icon="' + escapeHtml(w.icon_sha256) + '"' : '') +
        (w.iso_code ? ' data-sub="' + escapeHtml(w.iso_code) + '"' : '') + '>' + escapeHtml(w.name) + '</option>';
    }).join('');
    if (r.counter_wallet_uuid && !known) {
      options += '<option value="' + escapeHtml(r.counter_wallet_uuid) + '" selected>Кошелёк в архиве</option>';
    }
    return '<span class="st-flows" role="group" aria-label="Направление перевода">' + flow('out', 'Списание') + flow('in', 'Поступление') + '</span>' +
      pillSelectHtml(stFieldId(r.row_id, 'counter'),
        '<option value=""' + (r.counter_wallet_uuid ? '' : ' selected') + '>' + (r.flow === 'in' ? 'Откуда' : 'Куда') + ': выберите кошелёк</option>' + options, {
          compact: true, invalid: !!(err && err.field === 'counter'), disabled: !editable, attrs: ' data-f="counter"',
          ariaLabel: 'Второй кошелёк перевода',
        }) +
      (r.counter_source === 'rule' ? '<span class="st-cat-source">' + ST_SOURCE_TEXT.rule + '</span>' : '');
  }

  function stCategoryOptionsHtml(r) {
    var cats = aiAccounts ? aiAccounts.categories : [];
    var suggested = null;
    if (!r.category_uuid && r.suggestion) {
      cats.forEach(function (c) { if (c.name === r.suggestion) suggested = c; });
    }
    var html = '<option value=""' + (r.category_uuid ? '' : ' selected') + '>' + (suggested ? '—' : 'Выберите категорию') + '</option>';
    if (suggested) {
      html += '<option value="' + escapeHtml(suggested.uuid) + '"' +
        (suggested.icon_sha256 ? ' data-icon="' + escapeHtml(suggested.icon_sha256) + '"' : '') + '>' +
        escapeHtml(suggested.name) + ' · ИИ предлагает</option>';
    }
    var known = false;
    cats.forEach(function (c) {
      if (c === suggested) return;
      if (c.uuid === r.category_uuid) known = true;
      html += '<option value="' + escapeHtml(c.uuid) + '"' + (c.uuid === r.category_uuid ? ' selected' : '') +
        (c.icon_sha256 ? ' data-icon="' + escapeHtml(c.icon_sha256) + '"' : '') + '>' + escapeHtml(c.name) + '</option>';
    });
    if (r.category_uuid && !known) {
      html += '<option value="' + escapeHtml(r.category_uuid) + '" selected>Категория в архиве</option>';
    }
    return html;
  }

  function stProblemText(d, r) {
    if (r.check) return ST_CHECK_TEXT[r.check] || r.check;
    if (r.decision === 'skip') return 'пропущена — не будет записана';
    if (r.group === 'ignored') return r.source === 'rule' ? 'по правилу — не будет записана' : 'не будет записана';
    if (r.group === 'transfer' && ST_TRANSFER_TEXT[r.transfer_reason]) return ST_TRANSFER_TEXT[r.transfer_reason];
    if (r.match === 'imported' && r.group === 'imported') return 'уже импортировано из выписки раньше';
    if ((r.group === 'possible_duplicate' || r.group === 'exists') && r.match_candidates && r.match_candidates.length) {
      return 'похоже на: ' + r.match_candidates.map(function (c) {
        // Категория внесённой операции — по ней видно, дубль это или другая трата.
        return formatDate(c.date) + ' ' + groupThousands(r.amount) + ' ' + stSymbol(d) +
          (c.category_name ? ' · ' + c.category_name : '');
      }).join('; ');
    }
    if (r.group === 'exists') return 'отмечено как дубль';
    return '';
  }

  function stRowActionsHtml(d, r) {
    if (r.committed) return '<span class="st-mark-done">записано</span>';
    if (!stRowOpen(d, r)) return '';
    function btn(decision, label) {
      return '<button type="button" class="btn-chip" data-dec="' + decision + '">' + label + '</button>';
    }
    if (r.group === 'ignored') return btn('include', 'Вернуть');
    if (r.decision === 'skip') return btn('null', 'Вернуть');
    if (r.dir === 'income') return btn('ignore', 'Всегда пропускать');
    var html = '';
    if (r.group === 'possible_duplicate') html += btn('duplicate', 'Это дубль') + btn('include', 'Это новая');
    if (r.group === 'exists' || r.group === 'imported') html += btn('include', 'Всё равно записать');
    return html + btn('skip', 'Пропустить') + btn('ignore', 'Всегда пропускать');
  }

  function stFieldId(rowId, field) {
    return 'st-f-' + rowId + '-' + field;
  }

  function stRowHtml(d, r) {
    var editable = stRowEditable(d, r);
    var off = editable ? '' : ' disabled';
    var err = d.rowError[r.row_id];
    var src = (r.lines || []).map(function (l) { return l.n + '| ' + l.text; }).join('\n');
    var problem = stProblemText(d, r);
    var cat;
    if (r.dir === 'income') {
      cat = '<span class="st-dir">доход — не записывается</span>';
    } else if (r.dir === 'transfer') {
      cat = stTransferHtml(d, r, editable, err);
    } else {
      cat = pillSelectHtml(stFieldId(r.row_id, 'category'), stCategoryOptionsHtml(r), {
        compact: true, invalid: !!(err && err.field === 'category'), disabled: !editable, attrs: ' data-f="category"',
      }) +
        (!r.category_uuid || !ST_SOURCE_TEXT[r.source] ? ''
          : r.source === 'rule' && r.pattern
            ? '<button type="button" class="st-cat-source st-rule-link" data-open-rule="' + escapeHtml(r.pattern) +
              '" title="Открыть правило продавца">' + ST_SOURCE_TEXT.rule + '</button>'
            : '<span class="st-cat-source">' + ST_SOURCE_TEXT[r.source] + '</span>');
    }
    function invalid(field) { return err && err.field === field ? ' class="invalid"' : ''; }
    return '<div class="st-row' + (r.decision === 'skip' ? ' skipped' : '') + (r.committed ? ' committed' : '') +
      (d.selected[r.row_id] ? ' selected' : '') + ' st-g-' + r.group + '" role="row" data-row="' + escapeHtml(r.row_id) + '">' +
      '<span class="st-c-check"><input type="checkbox" data-sel aria-label="Выбрать строку"' +
      (d.selected[r.row_id] ? ' checked' : '') + off + '></span>' +
      '<span class="st-c-date"><input type="date" id="' + stFieldId(r.row_id, 'date') + '" data-f="date" max="' + isoDate(new Date()) +
      '" value="' + escapeHtml(r.date) + '"' + invalid('date') + off + '></span>' +
      '<span class="st-c-desc">' +
      '<span class="st-desc-line"><span class="st-desc" title="' + escapeHtml(src) + '">' + escapeHtml(r.description || '—') + '</span>' +
      (src ? '<button type="button" class="st-src-btn" data-src aria-label="Строка из выписки" title="Строка из выписки">i</button>' : '') +
      '</span>' +
      (d.srcOpen[r.row_id] ? '<pre class="st-src">' + escapeHtml(src) + '</pre>' : '') +
      '<input type="text" class="st-comment' + (err && err.field === 'comment' ? ' invalid' : '') + '" id="' +
      stFieldId(r.row_id, 'comment') + '" data-f="comment" maxlength="255" ' +
      'placeholder="Комментарий" value="' + escapeHtml(r.comment || '') + '"' + off + '>' +
      (problem ? '<span class="st-problem">' + escapeHtml(problem) + '</span>' : '') +
      (d.saving[r.row_id] ? '<span class="st-saving">сохраняю…</span>' : '') +
      (err ? '<span class="st-row-error">' + escapeHtml(err.message) + '</span>' : '') +
      '</span>' +
      '<span class="st-c-amount"><input type="text" inputmode="decimal" id="' + stFieldId(r.row_id, 'amount') + '" data-f="amount" value="' +
      escapeHtml(r.amount) + '"' + invalid('amount') + off + '><span class="st-sym">' + escapeHtml(stSymbol(d)) + '</span></span>' +
      '<span class="st-c-cat">' + cat + '</span>' +
      '<span class="st-c-act">' + stRowActionsHtml(d, r) + '</span>' +
      '</div>';
  }

  function stUnparsedHtml(d, u) {
    var a = d.addLine;
    if (a && a.n === u.n) {
      return '<div class="st-row st-unparsed st-adding" role="row" data-line="' + u.n + '">' +
        '<pre class="st-src">' + escapeHtml(u.n + '| ' + u.text) + '</pre>' +
        '<div class="st-add-grid">' +
        '<label class="ai-field">Дата<input type="date" id="st-add-date" max="' + isoDate(new Date()) + '" value="' + escapeHtml(a.date) + '"></label>' +
        '<label class="ai-field">Сумма<input type="text" inputmode="decimal" id="st-add-amount" value="' + escapeHtml(a.amount) + '"></label>' +
        '<div class="ai-field">Категория' +
        pillSelectHtml('st-add-category', stCategoryOptionsHtml({ category_uuid: a.category, suggestion: null })) + '</div>' +
        '<label class="ai-field ai-field-wide">Описание<input type="text" id="st-add-desc" value="' + escapeHtml(a.description) + '"></label>' +
        '</div>' +
        (a.error ? '<p class="err">' + escapeHtml(a.error) + '</p>' : '') +
        '<div class="st-add-actions">' +
        '<button type="button" class="btn" data-add-save>' + (a.busy ? 'Добавляю…' : 'Добавить') + '</button>' +
        '<button type="button" class="btn btn-secondary" data-add-cancel>Отмена</button>' +
        '</div></div>';
    }
    return '<div class="st-row st-unparsed" role="row" data-line="' + u.n + '">' +
      '<pre class="st-src">' + escapeHtml(u.n + '| ' + u.text) + '</pre>' +
      (d.data.status === 'ready' ? '<button type="button" class="btn-chip" data-add-line="' + u.n + '">Добавить как операцию</button>' : '') +
      '</div>';
  }

  function stRenderDetail() {
    var el = document.getElementById('st-detail');
    var d = stDetail;
    if (!el || !d) return;
    var back = '<button type="button" class="btn-chip st-back" data-st-back>← К импортам</button>';
    if (d.error) {
      el.innerHTML = back + reportsErrorHtml(d.error);
      stWireDetail(el);
      return;
    }
    if (!d.data) {
      el.innerHTML = back + '<p class="sub">Загрузка…</p>';
      stWireDetail(el);
      return;
    }
    var imp = d.data;
    var wallet = stWallet(d);
    var profile = stProfileText(imp);
    var head =
      back +
      '<div class="st-d-head">' +
      '<h2>' + escapeHtml(imp.source_name || 'Текст') + '</h2>' +
      '<div class="st-import-meta">' + escapeHtml([wallet ? wallet.name : '', stCreatedText(imp.created_at)].filter(Boolean).join(' · ')) + '</div>' +
      (profile ? '<div class="st-import-meta">' + escapeHtml(profile) + '</div>' : '') +
      (imp.profile_detect === 'none' || imp.profile_detect === 'ambiguous'
        ? '<div class="st-import-meta st-hint">Исправленные строки станут примерами для следующей выписки этого формата</div>' : '') +
      '</div>';
    if (imp.status !== 'ready' && imp.status !== 'done') {
      var p = imp.progress;
      el.innerHTML = head +
        '<div class="ai-status' + (imp.status === 'failed' ? ' ai-status-fail' : '') + '">' +
        (ST_ACTIVE.indexOf(imp.status) >= 0 ? '<span class="ai-spinner" aria-hidden="true"></span>' : '') +
        escapeHtml(stStatusText(imp)) + '</div>' +
        (imp.status === 'extracting' && p && p.total > 0
          ? '<div class="st-progress"><span style="width:' + Math.round(100 * p.done / p.total) + '%"></span></div>' : '') +
        (ST_ACTIVE.indexOf(imp.status) >= 0 ? '<p class="sub">Экран обновится сам, когда разбор закончится.</p>' : '');
      stWireDetail(el);
      return;
    }
    el.innerHTML = head +
      (imp.reconciled === false
        ? '<div class="ai-status ai-status-fail"><span>Не удалось сверить с внесёнными операциями — дубли не отмечены</span>' +
          '<button type="button" class="btn btn-secondary" data-reconcile>Сверить ещё раз</button></div>' : '') +
      (d.doneLine ? '<div class="ai-status ai-status-done">' + escapeHtml(d.doneLine) + '</div>' : '') +
      '<div class="st-chips" id="st-chips"></div>' +
      '<input type="search" class="st-search" id="st-search" placeholder="Поиск по описанию" value="' + escapeHtml(d.q) + '">' +
      '<div class="st-table" role="table">' +
      '<div class="st-row st-head" role="row">' +
      '<span class="st-c-check"><input type="checkbox" id="st-select-all" aria-label="Выбрать все видимые"></span>' +
      '<span class="st-c-date">' + stSortBtn('date', 'Дата') + '</span>' +
      '<span class="st-c-desc">' + stSortBtn('description', 'Описание') + '</span>' +
      '<span class="st-c-amount">' + stSortBtn('amount', 'Сумма') + '</span>' +
      '<span class="st-c-cat">Категория</span><span class="st-c-act"></span>' +
      '</div>' +
      '<div id="st-rows"></div>' +
      '</div>' +
      '<div class="st-footbar" id="st-footbar"></div>';
    d.rendered = null;
    stRenderSortHead();
    stRenderChips();
    stRenderRows();
    stRenderFoot();
    stWireDetail(el);
  }

  function stRenderChips() {
    var d = stDetail;
    var el = document.getElementById('st-chips');
    if (!el || !d || !d.data) return;
    var groups = d.data.groups || {};
    el.innerHTML = ST_GROUPS.map(function (g) {
      var n = groups[g[0]] || 0;
      return '<button type="button" class="ops-chip st-chip' + (d.groups[g[0]] ? ' active' : '') + (n ? '' : ' empty') +
        '" data-g="' + g[0] + '" aria-pressed="' + (d.groups[g[0]] ? 'true' : 'false') + '">' +
        escapeHtml(g[1]) + ' <b>' + n + '</b></button>';
    }).join('');
  }

  // Таблица: если набор видимых строк не изменился — заменяются только
  // изменившиеся строки (правка соседней строки не сбивает ввод в этой),
  // иначе — перерисовка целиком с возвратом фокуса в то же поле.
  function stRenderRows(full) {
    var d = stDetail;
    var el = document.getElementById('st-rows');
    if (!el || !d || !d.data) return;
    var all = stVisibleRows(d);
    var rows = all.slice(0, d.limit);
    var unparsed = stVisibleUnparsed(d);
    var ids = rows.map(function (r) { return r.row_id; });
    var html = {};
    rows.forEach(function (r) { html[r.row_id] = stRowHtml(d, r); });
    var tail = (all.length > rows.length
      ? '<button type="button" class="btn btn-secondary st-more" data-more>Показать ещё (' + (all.length - rows.length) + ')</button>' : '') +
      (unparsed.length ? '<div class="st-unparsed-title">Не разобрано — строки выписки с суммой, которых нет среди операций</div>' +
        unparsed.map(function (u) { return stUnparsedHtml(d, u); }).join('') : '') +
      (!rows.length && !unparsed.length ? '<p class="sub st-empty">Нет строк под выбранными группами.</p>' : '');
    var prev = d.rendered;
    var active = document.activeElement;
    var activeId = active && active.id && active.id.indexOf('st-') === 0 ? active.id : '';
    if (!full && prev && prev.ids.join(',') === ids.join(',') && prev.tail === tail) {
      ids.forEach(function (id) {
        if (prev.html[id] === html[id]) return;
        var old = el.querySelector('[data-row="' + id + '"]');
        if (old) old.outerHTML = html[id];
      });
    } else {
      el.innerHTML = ids.map(function (id) { return html[id]; }).join('') + tail;
    }
    d.rendered = { ids: ids, html: html, tail: tail };
    if (activeId && document.activeElement !== active) {
      var again = document.getElementById(activeId);
      if (again) again.focus();
    }
    var all2 = document.getElementById('st-select-all');
    if (all2) {
      var selectable = rows.filter(function (r) { return stRowEditable(d, r); });
      all2.checked = selectable.length > 0 && selectable.every(function (r) { return d.selected[r.row_id]; });
      all2.disabled = !selectable.length;
    }
  }

  function stSelectedIds(d) {
    return Object.keys(d.selected).filter(function (id) { return d.selected[id]; });
  }

  // Выбранные расходы: категория переводам не нужна.
  function stSelectedExpenses(d) {
    return (d.data.rows || []).filter(function (r) { return d.selected[r.row_id] && r.dir === 'expense'; })
      .map(function (r) { return r.row_id; });
  }

  // «на сумму 100 ₽» или «расходы 100 ₽, переводы 755 ₽» — их складывать нельзя.
  function stTotalText(d, ops) {
    var dir = {};
    (d.data.rows || []).forEach(function (r) { dir[r.row_id] = r.dir; });
    var transfers = ops.filter(function (o) { return dir[o.row_id] === 'transfer'; });
    if (!transfers.length) return ' на сумму ' + stOperationsTotal(d, ops);
    var expenses = ops.filter(function (o) { return dir[o.row_id] !== 'transfer'; });
    return ': ' + (expenses.length ? 'расходы ' + stOperationsTotal(d, expenses) + ', ' : '') + 'переводы ' + stOperationsTotal(d, transfers);
  }

  function stOperationsTotal(d, ops) {
    var cents = 0;
    ops.forEach(function (o) { cents += Math.round(parseFloat(o.amount) * 100); });
    return fmtNative((cents / 100).toFixed(2), stSymbol(d));
  }

  function stRenderFoot() {
    var d = stDetail;
    var el = document.getElementById('st-footbar');
    if (!el || !d || !d.data) return;
    var ops = d.data.operations || [];
    var selected = stSelectedIds(d);
    var html = '';
    if (selected.length) {
      html += '<div class="st-bulk">' +
        '<span class="st-bulk-count">Выбрано ' + selected.length + ':</span>' +
        (stSelectedExpenses(d).length ? pillSelectHtml('st-bulk-category',
          stCategoryOptionsHtml({ category_uuid: null, suggestion: null }).replace('Выберите категорию', 'Категория…'),
          { compact: true, ariaLabel: 'Категория для выбранных' }) : '') +
        '<button type="button" class="btn-chip" data-bulk-skip>Пропустить</button>' +
        '<button type="button" class="btn-chip" data-bulk-clear>Снять выбор</button>' +
        '</div>';
    }
    var w = d.write;
    var wallet = stWallet(d);
    if (d.confirmWrite) {
      var unparsed = (d.data.groups || {}).unparsed || 0;
      var lost = (d.data.rows || []).filter(function (r) {
        return r.group === 'transfer' && !r.committed && r.decision !== 'skip' && r.transfer_reason !== 'currency_differs';
      }).length;
      html += '<div class="st-confirm">' +
        '<p>Записать ' + ops.length + ' ' + pluralRu(ops.length, ['операцию', 'операции', 'операций']) +
        ' в «' + escapeHtml(wallet ? wallet.name : '') + '»' + stTotalText(d, ops) + '?</p>' +
        (lost ? '<p class="st-confirm-warn">Ещё ' + lost + ' ' + pluralRu(lost, ['перевод', 'перевода', 'переводов']) +
          ' без кошелька или направления — не ' + pluralRu(lost, ['запишется', 'запишутся', 'запишутся']) + '</p>' : '') +
        (unparsed ? '<p class="st-confirm-warn">Ещё ' + unparsed + ' ' + pluralRu(unparsed, ['строка', 'строки', 'строк']) +
          ' выписки не разобрано — <button type="button" class="link-btn" data-show-unparsed>посмотреть</button></p>' : '') +
        '<div class="st-add-actions"><button type="button" class="btn" data-write-yes>Записать</button>' +
        '<button type="button" class="btn btn-secondary" data-write-no>Отмена</button></div>' +
        '</div>';
    } else if (w && (w.busy || w.error)) {
      html += '<div class="st-write-status' + (w.error ? ' fail' : '') + '">' +
        (w.busy ? '<span class="ai-spinner" aria-hidden="true"></span>' : '') +
        '<span>Записано ' + w.done + ' из ' + w.total + (w.error ? '. Не удалось записать остальные — ' + escapeHtml(w.error) : '') + '</span>' +
        (w.error ? '<button type="button" class="btn" data-write-retry>Повторить</button>' : '') +
        '</div>';
    } else if (d.data.status === 'ready') {
      html += '<button type="button" class="btn st-write-btn" data-write' + (ops.length ? '' : ' disabled') + '>Записать ' + ops.length + '</button>';
    }
    el.innerHTML = html;
    el.hidden = !html;
  }

  function stAfterData(d) {
    var rows = d.data.rows || [];
    var alive = {};
    rows.forEach(function (r) { if (stRowEditable(d, r)) alive[r.row_id] = true; });
    Object.keys(d.selected).forEach(function (id) { if (!alive[id]) delete d.selected[id]; });
    stRenderChips();
    stRenderRows();
    stRenderFoot();
  }

  // Правки строк (D5): по одной в полёте — следующая ждёт ответа предыдущей,
  // ответ сервера — источник истины (в нём и соседние строки по правилу).
  // Ошибка — значение откатывается (строка рисуется из прежнего ответа).
  function stPatchRows(patches, field) {
    var d = stDetail;
    if (!d || !patches.length) return;
    var ids = patches.map(function (p) { return p.row_id; });
    ids.forEach(function (id) {
      d.saving[id] = (d.saving[id] || 0) + 1;
      delete d.rowError[id];
    });
    stRenderRows();
    d.queue = d.queue
      .then(function () { return stApi('PATCH', stImportUrl(d.id) + '/rows', { rows: patches }); })
      .then(function (data) {
        ids.forEach(function (id) { d.saving[id] -= 1; });
        if (stDetail !== d || !data) return;
        d.data = data;
        stAfterData(d);
      }, function (err) {
        ids.forEach(function (id) { d.saving[id] -= 1; });
        if (stDetail !== d) return;
        var code = err.body && err.body.error;
        var message = ST_PATCH_ERROR[code] || 'Не сохранилось: ' + err.message;
        ids.forEach(function (id) { d.rowError[id] = { field: field, message: message }; });
        if (err.status === 409) stLoadDetail(false);
        stRenderRows(true);
      });
  }

  function stNormalizeAmount(value) {
    var a = value.replace(/[\s ]/g, '').replace(',', '.');
    return /^\d+(\.\d{1,2})?$/.test(a) && parseFloat(a) > 0 ? a : '';
  }

  function stEditRow(rowId, field, value) {
    var d = stDetail;
    var patch = { row_id: rowId };
    if (field === 'amount') {
      var amount = stNormalizeAmount(value);
      if (!amount) {
        d.rowError[rowId] = { field: 'amount', message: ST_PATCH_ERROR.bad_amount };
        stRenderRows(true);
        return;
      }
      patch.amount = amount;
    } else if (field === 'date') {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) {
        d.rowError[rowId] = { field: 'date', message: 'Укажите дату' };
        stRenderRows(true);
        return;
      }
      patch.date = value;
    } else if (field === 'category') {
      patch.category_uuid = value || null;
    } else if (field === 'counter') {
      patch.counter_wallet_uuid = value || null;
    } else if (field === 'comment') {
      patch.comment = value.trim() ? value.trim().slice(0, 255) : null;
    }
    stPatchRows([patch], field);
  }

  function stAddRow() {
    var d = stDetail;
    var a = d && d.addLine;
    if (!a || a.busy) return;
    var amount = stNormalizeAmount(a.amount);
    if (!amount) a.error = ST_PATCH_ERROR.bad_amount;
    else if (!/^\d{4}-\d{2}-\d{2}$/.test(a.date)) a.error = 'Укажите дату';
    else a.error = '';
    if (a.error) {
      stRenderRows(true);
      return;
    }
    a.busy = true;
    stRenderRows(true);
    var body = { line: a.n, amount: amount, date: a.date, description: a.description.trim() };
    if (a.category) body.category_uuid = a.category;
    d.queue = d.queue
      .then(function () { return stApi('POST', stImportUrl(d.id) + '/rows', body); })
      .then(function (data) {
        if (stDetail !== d || !data) return;
        d.addLine = null;
        d.data = data;
        stAfterData(d);
      }, function (err) {
        if (stDetail !== d) return;
        a.busy = false;
        a.error = ST_PATCH_ERROR[err.body && err.body.error] || 'Не удалось добавить: ' + err.message;
        stRenderRows(true);
      });
  }

  // POST /sync/push одной пачкой (тот же путь и та же таблица исходов, что у
  // траты текстом, см. aiPush). batch_id — новый на каждую отправку:
  // идемпотентность держится на uuid операций (op_uuid импорта, D6).
  function stPush(batch, retriedDevice) {
    return apiFetch('/sync/push', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        batch_id: uuidV4(),
        device_name: 'Веб-браузер',
        changes: {
          operation: batch.map(function (o) {
            return { uuid: o.uuid, date: o.date, acc_fr_uuid: o.acc_fr_uuid, acc_to_uuid: o.acc_to_uuid, amount: o.amount, comment: o.comment };
          }),
        },
      }),
    }).then(function (res) {
      if (res.status === 401) {
        renderLogin();
        var stop = new Error('login');
        stop.login = true;
        throw stop;
      }
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (res.ok) return;
        var code = data && data.error ? data.error : '';
        if (res.status === 403 && code === 'device_required') {
          if (retriedDevice) throw new Error('перезайдите, чтобы записывать траты из браузера');
          return fetch('/auth/refresh', { method: 'POST', credentials: 'include' }).then(function () {
            return stPush(batch, true);
          });
        }
        if (res.status >= 500) throw new Error('попробуйте ещё раз');
        throw new Error(AI_PUSH_ERROR_TEXT[code] || code || 'HTTP ' + res.status);
      });
    }, function () {
      throw new Error('попробуйте ещё раз');
    });
  }

  function stPushBatches(d, ops) {
    if (!ops.length) return Promise.resolve();
    var batch = ops.slice(0, ST_PUSH_BATCH);
    return stPush(batch, false)
      .then(function () {
        return stApi('POST', stImportUrl(d.id) + '/committed', { row_ids: batch.map(function (o) { return o.row_id; }) })
          .catch(function () { throw new Error('попробуйте ещё раз'); });
      })
      .then(function (data) {
        if (!data) {
          var stop = new Error('login');
          stop.login = true;
          throw stop;
        }
        d.write.done += batch.length;
        if (stDetail === d) {
          d.data = data;
          stAfterData(d);
        }
        return stPushBatches(d, ops.slice(ST_PUSH_BATCH));
      });
  }

  // «Записать N» (D6): перечитать импорт, записать его готовые операции
  // пачками по 50 с /committed после каждой. «Повторить» после сбоя —
  // та же функция: импорт отдаёт только ещё не отмеченные строки.
  function stWrite() {
    var d = stDetail;
    if (!d || (d.write && d.write.busy)) return;
    d.confirmWrite = false;
    d.doneLine = '';
    var done = d.write ? d.write.done : 0;
    d.write = { done: done, total: done, busy: true, error: '' };
    stRenderFoot();
    d.queue = d.queue
      .then(function () { return stApi('GET', stImportUrl(d.id)); })
      .then(function (data) {
        if (!data) {
          var stop = new Error('login');
          stop.login = true;
          throw stop;
        }
        d.data = data;
        var ops = data.operations || [];
        d.write.total = d.write.done + ops.length;
        if (stDetail === d) stAfterData(d);
        return stPushBatches(d, ops);
      })
      .then(function () {
        var written = d.write.done;
        var left = (d.data.rows || []).filter(function (r) { return !r.committed; }).length;
        d.write = null;
        d.doneLine = 'Готово: записано ' + written + ', пропущено ' + left;
        // Записанное должно появиться в отчётах без F5 — как у траты текстом.
        reportsCache = {};
        refreshPeriod();
        if (stDetail === d) stRenderDetail();
      }, function (err) {
        if (err.login) return;
        d.write.busy = false;
        d.write.error = err.message || 'попробуйте ещё раз';
        if (stDetail === d) stRenderFoot();
      });
  }

  function stWireDetail(el) {
    var root = document.getElementById('st-root');
    if (!root || root.getAttribute('data-wired-detail') === '1') return;
    root.setAttribute('data-wired-detail', '1');
    root.addEventListener('click', function (ev) {
      var d = stDetail;
      if (!d) return;
      var t = ev.target.closest('button');
      if (!t) return;
      if (t.hasAttribute('data-st-back')) return stBackToList();
      if (!d.data) return;
      var rowEl = t.closest('[data-row]');
      var rowId = rowEl ? rowEl.getAttribute('data-row') : '';
      if (t.hasAttribute('data-g')) {
        var g = t.getAttribute('data-g');
        d.groups[g] = !d.groups[g];
        d.limit = ST_PAGE;
        stRenderChips();
        stRenderRows(true);
        return;
      }
      if (t.hasAttribute('data-sort')) {
        var key = t.getAttribute('data-sort');
        // Повторный клик по той же колонке — другое направление.
        d.sort = { key: key, dir: d.sort.key === key ? -d.sort.dir : 1 };
        d.limit = ST_PAGE;
        stRenderSortHead();
        stRenderRows(true);
        return;
      }
      if (t.hasAttribute('data-reconcile')) return stLoadDetail(true);
      if (t.hasAttribute('data-open-rule')) return stOpenRule(t.getAttribute('data-open-rule'));
      if (t.hasAttribute('data-src') && rowId) {
        d.srcOpen[rowId] = !d.srcOpen[rowId];
        return stRenderRows();
      }
      if (t.hasAttribute('data-dec') && rowId) {
        var dec = t.getAttribute('data-dec');
        return stPatchRows([{ row_id: rowId, decision: dec === 'null' ? null : dec }], 'decision');
      }
      if (t.hasAttribute('data-flow') && rowId) {
        if (t.getAttribute('aria-pressed') === 'true') return;
        return stPatchRows([{ row_id: rowId, flow: t.getAttribute('data-flow') }], 'flow');
      }
      if (t.hasAttribute('data-more')) {
        d.limit += ST_PAGE;
        return stRenderRows(true);
      }
      if (t.hasAttribute('data-add-line')) {
        var n = parseInt(t.getAttribute('data-add-line'), 10);
        var line = (d.data.unparsed || []).filter(function (u) { return u.n === n; })[0];
        d.addLine = { n: n, date: '', amount: '', category: '', description: line ? line.text.trim() : '', error: '', busy: false };
        return stRenderRows(true);
      }
      if (t.hasAttribute('data-add-cancel')) {
        d.addLine = null;
        return stRenderRows(true);
      }
      if (t.hasAttribute('data-add-save')) return stAddRow();
      if (t.hasAttribute('data-bulk-skip')) {
        return stPatchRows(stSelectedIds(d).map(function (id) { return { row_id: id, decision: 'skip' }; }), 'decision');
      }
      if (t.hasAttribute('data-bulk-clear')) {
        d.selected = {};
        stRenderRows();
        return stRenderFoot();
      }
      if (t.hasAttribute('data-write')) {
        d.confirmWrite = true;
        return stRenderFoot();
      }
      if (t.hasAttribute('data-write-no')) {
        d.confirmWrite = false;
        return stRenderFoot();
      }
      if (t.hasAttribute('data-write-yes') || t.hasAttribute('data-write-retry')) return stWrite();
      if (t.hasAttribute('data-show-unparsed')) {
        d.confirmWrite = false;
        d.groups = { unparsed: true };
        stRenderChips();
        stRenderRows(true);
        stRenderFoot();
        var rowsEl = document.getElementById('st-rows');
        if (rowsEl) rowsEl.scrollIntoView({ block: 'start' });
      }
    });
    root.addEventListener('input', function (ev) {
      var d = stDetail;
      if (!d) return;
      var t = ev.target;
      if (t.id === 'st-search') {
        d.q = t.value;
        d.limit = ST_PAGE;
        stRenderRows(true);
        return;
      }
      if (d.addLine && t.id && t.id.indexOf('st-add-') === 0) {
        var key = { 'st-add-date': 'date', 'st-add-amount': 'amount', 'st-add-category': 'category', 'st-add-desc': 'description' }[t.id];
        if (key) d.addLine[key] = t.value;
      }
    });
    root.addEventListener('change', function (ev) {
      var d = stDetail;
      if (!d || !d.data) return;
      var t = ev.target;
      if (t.id === 'st-add-category' && d.addLine) {
        d.addLine.category = t.value;
        return;
      }
      if (t.id === 'st-select-all') {
        stVisibleRows(d).slice(0, d.limit).forEach(function (r) {
          if (stRowEditable(d, r)) {
            if (t.checked) d.selected[r.row_id] = true;
            else delete d.selected[r.row_id];
          }
        });
        stRenderRows();
        stRenderFoot();
        return;
      }
      if (t.id === 'st-bulk-category') {
        if (!t.value) return;
        stPatchRows(stSelectedExpenses(d).map(function (id) { return { row_id: id, category_uuid: t.value }; }), 'category');
        return;
      }
      var rowEl = t.closest('[data-row]');
      if (!rowEl) return;
      var rowId = rowEl.getAttribute('data-row');
      if (t.hasAttribute('data-sel')) {
        if (t.checked) d.selected[rowId] = true;
        else delete d.selected[rowId];
        stRenderRows();
        stRenderFoot();
        return;
      }
      var field = t.getAttribute('data-f');
      if (field) stEditRow(rowId, field, t.value);
    });
  }

  // Сайдбар-навигация "Отчётов" — группы/пункты взяты из VIEWS в
  // Design/.../Отчёты - веб (офлайн).html (11 пунктов в 4 группах: Обзор ·
  // Куда уходит · Когда · Насколько изменилось — плюс пятая, "Кошелёк", ниже).
  // Реальные данные у нас сегодня под 'over' (Баланс/Доход/Расход), 'ops'
  // (GET /api/reports/operations), 'struct' (GET /api/reports/expense-structure),
  // 'cats' (переиспользует /api/reports/operations, см. refreshCategories) и
  // 'wal' (GET /api/reports/wallet-turnover + переиспользование /balance, см.
  // refreshWalletBalances) — остальные пять НЕ убраны (виден масштаб
  // задуманного отчёта), а задизейблены: без onClick, .nav-item:disabled,
  // бейдж "скоро".
  var REPORTS_NAV = [
    { group: '', items: [['over', 'Обзор', true], ['ops', 'Список операций', true]] },
    { group: 'Куда уходит', items: [
        ['struct', 'Структура расходов', true],
        ['cats', 'Категории во времени', true],
        ['heat', 'Категории по месяцам', true],
        ['flow', 'Поток денег', true],
        ['top', 'Крупнейшие траты', true],
    ] },
    { group: 'Когда', items: [
        ['cal', 'Календарь трат', true],
        ['rhythm', 'Ритм недели', true],
        ['pace', 'Темп месяца', true],
    ] },
    { group: 'Насколько изменилось', items: [
        ['dyn', 'Динамика', true],
        ['change', 'Что изменилось', true],
        ['check', 'Средний чек и частота', true],
    ] },
    { group: 'Кошелёк', items: [
        ['wal', 'Кошельки и остатки', true],
        ['cap', 'Капитал', true],
        ['cur', 'Курсы валют', true],
        ['acc', 'Доступ и приглашения', true],
        ['icons', 'Иконки', true],
    ] },
    // id — группа скрыта, пока не ответил GET /api/ai/status (см. refreshAiStatus).
    { group: 'ИИ', id: 'nav-group-ai', items: [['ai', 'ИИ', true]] },
    // Так же скрыта до GET /api/docs/status (см. refreshDocsStatus).
    { group: 'Справка', id: 'nav-group-docs', items: [['docs', 'Справка', true]] },
  ];

  // Экраны, реально построенные в разметке renderReports() (см. ниже) —
  // общий список для switchReportsView (что скрывать/показывать) и
  // parseReportsHash (что можно восстановить из hash при F5). Раньше это
  // был буквальный литерал в обоих местах — вынесен один раз, чтобы
  // добавление вкладки не значило править два места по отдельности.
  var REPORTS_BUILT_VIEWS = ['over', 'ops', 'struct', 'dyn', 'cats', 'heat', 'flow', 'top', 'cal', 'rhythm', 'pace', 'change', 'check', 'wal', 'cap', 'cur', 'acc', 'icons', 'ai', 'docs'];

  // Нижняя панель вкладок мобильной раскладки (по прямому запросу — "меню
  // неудобное: открыл — занимает много места, надо прятать ещё одним нажатием").
  // [вид, подпись, path иконки 24×24]. Остальные пункты — в шторке "Ещё": это
  // тот же сайдбар, на телефоне он выезжает снизу без пунктов, уже стоящих в
  // панели, и без "скоро" (см. style.css, .in-tabbar).
  var MOBILE_TABS = [
    ['over', 'Обзор', 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z'],
    ['ops', 'Операции', 'M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01'],
    ['struct', 'Структура', 'M12 3a9 9 0 1 0 9 9h-9zM15 3.5a9 9 0 0 1 5.5 5.5H15z'],
    ['dyn', 'Динамика', 'M3 20h18M5 16l4-5 4 3 6-8']
  ];

  function isMobileTabView(view) {
    return MOBILE_TABS.some(function (t) { return t[0] === view; });
  }

  function mobileTabbarHtml() {
    function tab(attrs, label, path) {
      return '<button type="button" class="mobile-tab" ' + attrs + '>' +
        '<svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true"><path d="' + path + '" fill="none" ' +
        'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>' +
        '<span>' + escapeHtml(label) + '</span></button>';
    }
    return '<nav class="mobile-tabbar" id="mobile-tabbar">' +
      MOBILE_TABS.map(function (t) { return tab('data-tab="' + t[0] + '"', t[1], t[2]); }).join('') +
      tab('id="mobile-more-btn"', 'Ещё', 'M5 12h.01M12 12h.01M19 12h.01') +
      '</nav>';
  }
  // Вкладки, не зависящие ни от периода, ни от валюты эквивалента (см.
  // refreshCurrencyPairs/refreshAccess/refreshIcons — зовутся вне
  // refreshPeriod) — на них фильтр в шапке скрыт (switchReportsView).
  var PERIOD_FREE_VIEWS = ['cur', 'acc', 'icons', 'ai', 'docs'];

  // Заголовок/подзаголовок каждого пункта — то же TITLES из дизайна, но
  // текстом только у реализованных: у отключённых пунктов заголовок никогда
  // не показывается (на них нельзя переключиться).
  var REPORTS_TITLES = {
    over: ['Обзор', 'Сколько уходит, куда и как это менялось'],
    ops: ['Список операций', 'Каждая проводка периода: поиск, фильтры и разбор одной операции'],
    struct: ['Структура расходов', 'Доли категорий в расходе за период и сдвиг долей'],
    dyn: ['Динамика', 'Расход и доход период за периодом, выбранный бакет — по категориям'],
    cats: ['Категории во времени', 'Крупнейшие категории расхода — тренд по выбранному периоду'],
    heat: ['Категории по месяцам', 'Какие категории растут и в какие месяцы расход вспыхивает'],
    rhythm: ['Ритм недели', 'В какие дни недели и на что уходят деньги'],
    change: ['Что изменилось', 'Из чего сложилась разница расхода между периодами'],
    check: ['Средний чек и частота', 'Расход — это сколько раз и на какую сумму: что растёт, частота или чек'],
    flow: ['Поток денег', 'Откуда пришли деньги периода, куда ушли и сколько осталось'],
    top: ['Крупнейшие траты', 'Самые крупные операции расхода периода'],
    cal: ['Календарь трат', 'Расход по дням: где траты копились и где их не было'],
    pace: ['Темп месяца', 'Укладывается ли месяц в обычный расход'],
    wal: ['Кошельки и остатки', 'Где лежат деньги: остаток каждого счёта, обороты за период и валюты'],
    cap: ['Капитал', 'Во что вложены деньги и как менялась оценка'],
    cur: ['Курсы валют', 'Валютные пары и история их курса — добавление, изменение и удаление вручную'],
    acc: ['Доступ и приглашения', 'Кто видит этот кошелёк и как пригласить ещё одного человека'],
    icons: ['Иконки', 'Все иконки, доступные этому кошельку: общий набор и добавленные вами'],
    ai: ['ИИ', 'Трата своими словами и импорт выписки банка — проверьте и запишите'],
    docs: ['Справка', 'Спросите своими словами, как устроено приложение, — ответ по его описанию'],
  };

  // Текущий пункт навигации — модульная переменная (тот же приём, что и
  // currentUser): переключается кликом по пункту, читается при построении
  // и обновлении разметки, без повторного похода в сеть (обе вкладки грузят
  // данные один раз, при первом открытии "Отчётов" — см. конец renderReports()).
  var reportsView = 'over';

  // "Назад" (по прямому запросу) — стек состояний "Отчётов", а не просто
  // "прошлая вкладка": период/валюта — ОДНИ поля в шапке на все вкладки
  // разом (см. renderReports); режим сравнения (`#structure-cmp-mode`) —
  // тоже ОДНО общее значение на все вкладки (его самого читают "Обзор" и
  // "Структура", просто её виджет физически переехал внутрь "Обзора" — к
  // "Что изменилось", см. там же), поэтому переход "с деталями" (кнопки
  // "Вся динамика →"/"Подробно →", клик по столбцу "Обзора" — см.
  // goToMonthDetail) обязан запомнить фильтр ДО перехода, а не только
  // вкладку: пока пользователь разглядывал детали, он мог успеть поменять
  // период/валюту/сравнение прямо там, и "Назад" должен вернуть то, что
  // было, а не то, что оказалось в полях к моменту клика по "Назад".
  //
  // Обычные клики по пунктам сайдбара НЕ пушат сюда — это осознанный прямой
  // переход пользователя, не "детализация", и вести историю по каждому
  // такому клику означало бы копировать сам сайдбар отдельной кнопкой
  // "Назад" без всякой пользы.
  var reportsHistory = [];

  function captureReportsState(view) {
    return {
      view: view,
      periodFrom: document.getElementById('period-from').value,
      periodTo: document.getElementById('period-to').value,
      eqCurrency: document.getElementById('eq-currency').value,
      cmpMode: document.getElementById('structure-cmp-mode').value,
      paceCat: paceCat,
      // Экран проверки импорта — подсостояние вкладки "ИИ" (#/reports/ai/import/<id>).
      aiImport: view === 'ai' && stDetail ? stDetail.id : '',
    };
  }

  function updateReportsBackButton() {
    var btn = document.getElementById('reports-back-btn');
    if (btn) btn.hidden = reportsHistory.length === 0;
  }

  function pushReportsHistory() {
    reportsHistory.push(captureReportsState(reportsView));
    updateReportsBackButton();
  }

  // Интеграция с History API браузера (по прямому запросу — "чтобы
  // отрабатывали назад/вперёд") — ОТДЕЛЬНЫЙ слой поверх reportsHistory
  // выше, не замена ей: reportsHistory/pushReportsHistory по-прежнему
  // считает "Назад" только детализациями (см. её же комментарий), эта же
  // часть пушит запись браузерной истории на КАЖДОЕ переключение вкладки
  // (switchReportsView) — обычные клики по сайдбару тоже должны отменяться
  // кнопкой "Назад" самого браузера, это уже его встроенное ожидание, а не
  // решение конкретно этого приложения.
  //
  // Hash, не путь ("#/reports/over?..."): wallet-web отдаёт статику без
  // серверного роутинга (см. README) — путь вроде "/reports/dyn" при
  // обновлении страницы (F5) ушёл бы прямо на сервер и словил бы 404;
  // hash браузер на сервер никогда не отправляет.
  var isApplyingHistoryState = false; // true — идёт восстановление состояния (popstate/F5/"Назад"), switchReportsView не должен пушить новую запись

  function reportsHashFor(state) {
    var query = 'from=' + encodeURIComponent(state.periodFrom) +
      '&to=' + encodeURIComponent(state.periodTo) +
      '&eq=' + encodeURIComponent(state.eqCurrency) +
      '&cmp=' + encodeURIComponent(state.cmpMode) +
      (state.view === 'pace' && state.paceCat ? '&cat=' + encodeURIComponent(state.paceCat) : '');
    var tail = state.view === 'ai' && state.aiImport ? '/import/' + encodeURIComponent(state.aiImport) : '';
    return '#/reports/' + state.view + tail + '?' + query;
  }

  // Разбор location.hash в то же состояние — используется только при самой
  // первой загрузке страницы (см. boot()), чтобы F5 на "Отчётах" вернул тот
  // же экран/фильтр, а не всегда стартовый "Обзор" с фильтром по умолчанию.
  function parseReportsHash(hash) {
    var m = /^#\/reports\/([a-z]+)(?:\/import\/([0-9a-fA-F-]+))?\?(.*)$/.exec(hash || '');
    if (!m || REPORTS_BUILT_VIEWS.indexOf(m[1]) < 0) return null;
    var params = {};
    m[3].split('&').forEach(function (pair) {
      var kv = pair.split('=');
      if (kv[0]) params[kv[0]] = decodeURIComponent(kv[1] || '');
    });
    if (!params.from || !params.to) return null;
    return {
      screen: 'reports',
      view: m[1],
      periodFrom: params.from,
      periodTo: params.to,
      eqCurrency: params.eq || eqCurrencyPlaceholder(),
      cmpMode: params.cmp || getCmpModePreference(),
      paceCat: m[1] === 'pace' ? params.cat || '' : '',
      aiImport: m[1] === 'ai' && m[2] ? m[2] : '',
    };
  }

  function pushReportsUrlState(view) {
    var state = captureReportsState(view);
    state.screen = 'reports';
    history.pushState(state, '', reportsHashFor(state));
  }

  // Один replaceState (не push — это не новый переход, а уточнение уже
  // показанного экрана) сразу после самой первой отрисовки "Отчётов" (см.
  // boot()): без него history.state первой записи остался бы null, и самое
  // первое нажатие браузерного "Вперёд" после ухода отсюда назад не нашло
  // бы, куда возвращаться (см. popstate-обработчик ниже — он игнорирует
  // записи без state.screen === 'reports').
  function replaceReportsUrlState(view) {
    var state = captureReportsState(view);
    state.screen = 'reports';
    history.replaceState(state, '', reportsHashFor(state));
  }

  // Восстанавливает и фильтр, и вкладку из запомненной записи, а не просто
  // showReportsView() поверх ТЕКУЩЕГО фильтра — иначе кнопка вернула бы на
  // нужную вкладку, но с уже изменённым, чужим фильтром. refreshPeriod() в
  // конце — полная перезагрузка всех вкладок под восстановленный фильтр,
  // тот же вызов, что и у кнопки "Обновить". Общая для трёх источников
  // восстановления — reportsHistory ("Назад"), popstate (браузерные
  // Назад/Вперёд) и самой первой загрузки по hash (F5) — вместо трёх копий
  // одного и того же куска.
  function applyReportsHistoryState(state) {
    document.getElementById('period-from').value = state.periodFrom;
    document.getElementById('period-to').value = state.periodTo;
    document.getElementById('eq-currency').value = state.eqCurrency;
    CMP_PILL_IDS.forEach(function (id) { pillPickerSetValue(id, state.cmpMode); });
    paceCat = state.paceCat || '';
    // Пикер валюты не читает #eq-currency сам по себе (это просто hidden
    // input, см. renderReports) — кнопку/список надо перерисовать явно,
    // иначе они молча продолжат показывать валюту, которая была ДО «Назад».
    renderCurrencyPickerButton();
    renderCurrencyPickerList();
    // Восстановление — не новый переход, а возврат к уже существовавшей
    // записи истории: switchReportsView не должен пушить её ещё раз поверх
    // самой себя.
    // Список импортов или экран проверки — до переключения: если статус ИИ
    // ещё не пришёл (F5), refreshAiStatus откроет тот же экран позже.
    if (state.view === 'ai') stShowImport(state.aiImport || null);
    isApplyingHistoryState = true;
    switchReportsView(state.view);
    isApplyingHistoryState = false;
    updateReportsBackButton();
    refreshPeriod();
  }

  function goReportsBack() {
    var state = reportsHistory.pop();
    if (!state) return;
    applyReportsHistoryState(state);
  }

  // Браузерные Назад/Вперёд — попадание на уже существующую запись истории.
  // Если "Отчёты" сейчас даже не открыты (ушли на "Кошельки"/админку) —
  // сперва отстраиваем экран заново (renderReports() сама вызывает
  // switchReportsView('over') внутри — тоже под isApplyingHistoryState,
  // чтобы не запушить лишнюю промежуточную запись), а уже потом накладываем
  // на него реальное состояние из истории.
  window.addEventListener('popstate', function (ev) {
    var state = ev.state;
    if (!state || state.screen !== 'reports') return;
    if (!document.getElementById('reports-shell')) {
      isApplyingHistoryState = true;
      renderReports();
      isApplyingHistoryState = false;
    }
    applyReportsHistoryState(state);
  });

  function reportsNavItemHtml(view, label, enabled) {
    if (!enabled) {
      return (
        '<button type="button" class="nav-item" disabled>' + escapeHtml(label) +
        '<span class="soon">скоро</span></button>'
      );
    }
    return (
      '<button type="button" class="nav-item' + (view === reportsView ? ' active' : '') +
      (isMobileTabView(view) ? ' in-tabbar' : '') +
      '" data-view="' + view + '">' + escapeHtml(label) + '</button>'
    );
  }

  function reportsNavHtml() {
    return REPORTS_NAV.map(function (g) {
      var label = g.group ? '<div class="nav-group-label">' + escapeHtml(g.group) + '</div>' : '';
      var items = g.items.map(function (it) { return reportsNavItemHtml(it[0], it[1], it[2]); }).join('');
      var idAttr = g.id ? ' id="' + g.id + '" hidden' : '';
      return '<div class="nav-group"' + idAttr + '>' + label + items + '</div>';
    }).join('');
  }

  // Переключение вкладки БЕЗ повторного запроса — все четыре (Обзор/Список
  // операций/Структура/Динамика) уже загружены целиком при открытии
  // "Отчётов" (см. refreshPeriod() внизу renderReports()), здесь только
  // видимость и заголовок/активный пункт меню.
  function switchReportsView(view) {
    // "ИИ" скрыт (или статус ещё не пришёл) — прямая ссылка, F5 и
    // "Назад"/"Вперёд" на него открывают "Обзор". Пока статуса нет, просьбу
    // запоминаем: refreshAiStatus переключит, если ИИ окажется включён.
    // То же для «Справки» (refreshDocsStatus).
    if (view === 'ai' && aiStatus !== true) {
      aiRestorePending = aiStatus === null;
      docsRestorePending = false;
      view = 'over';
    } else if (view === 'docs' && docsStatus !== true) {
      docsRestorePending = docsStatus === null;
      aiRestorePending = false;
      view = 'over';
    } else if (view !== 'over') {
      aiRestorePending = false; // пользователь ушёл сам — не перебивать его выбор
      docsRestorePending = false;
    }
    // Ушли со «Справки» — вопрос и ответ не хранятся (спека docs-assistant).
    if (reportsView === 'docs' && view !== 'docs') docsReset();
    // Ушли с "ИИ" посреди разбора — задание снимается, текст остаётся в поле.
    if (reportsView === 'ai' && view !== 'ai' && aiPhase === 'parsing') {
      aiCancelParsing();
      renderAiRoot();
    }
    // Обычный заход на «Темп месяца» (меню, вкладка) — все расходы; категория
    // остаётся только при переходе со «Структуры расходов» и при восстановлении по адресу.
    if (view === 'pace' && reportsView !== 'pace' && !isApplyingHistoryState && !paceKeepCat && paceCat) {
      paceCat = '';
      paceApplyCat();
    }
    var enteringAi = view === 'ai' && reportsView !== 'ai';
    // Модальное окно валюты в скрытой вкладке оставило бы страницу инертной
    // (уйти можно "Назад" браузера) — закрываем (currency-form-ux D2).
    if (view !== 'cur') closeCurCurrencyDialog();
    reportsView = view;
    REPORTS_BUILT_VIEWS.forEach(function (v) {
      document.getElementById('view-' + v).hidden = v !== view;
    });
    Array.prototype.forEach.call(document.querySelectorAll('.nav-item[data-view]'), function (btn) {
      btn.classList.toggle('active', btn.getAttribute('data-view') === view);
    });
    Array.prototype.forEach.call(document.querySelectorAll('.mobile-tab[data-tab]'), function (btn) {
      btn.classList.toggle('active', btn.getAttribute('data-tab') === view);
    });
    var moreBtn = document.getElementById('mobile-more-btn');
    if (moreBtn) moreBtn.classList.toggle('active', !isMobileTabView(view));
    // Фильтр периода (сводка + панель) — только на вкладках, которые от него
    // зависят (по прямому запросу: на "Доступе и приглашениях" он был лишним
    // и ломал вид шапки), см. PERIOD_FREE_VIEWS.
    document.querySelector('.reports-header').classList.toggle('no-period', PERIOD_FREE_VIEWS.indexOf(view) >= 0);
    updateOpsSidebarStickyOffset();
    var t = REPORTS_TITLES[view];
    document.getElementById('reports-title').textContent = t[0];
    document.getElementById('reports-subtitle').textContent = t[1];
    // Карта расходов меряет РЕАЛЬНУЮ ширину контейнера (clientWidth) — пока
    // вкладка была скрыта (hidden -> display:none), ширина читалась бы как 0.
    // Пересчитываем именно в момент, когда контейнер становится видимым.
    if (view === 'struct') renderTreemapIfVisible();
    // Календарь трат открывается прокрученным к свежим неделям — scrollWidth у
    // скрытой вкладки равен 0, поэтому прокрутка делается при показе.
    if (view === 'cal') calScrollToEnd();
    if (view === 'heat') heatScrollToEnd(); // то же для карты по месяцам
    // Импорты: зашли на "ИИ" — список сразу свежий и опрос раз в 5 с, ушли —
    // опрос реже (только ради метки), см. stSchedulePoll.
    if (enteringAi) stLoadImports();
    else stSchedulePoll();
    // Каждое переключение вкладки — запись в браузерной истории (см.
    // isApplyingHistoryState выше), КРОМЕ восстановления уже существующей
    // записи (иначе "Назад" сам себя тут же запушил бы вперёд повторно).
    if (!isApplyingHistoryState) pushReportsUrlState(view);
  }

  // Сворачивание левого меню (по прямому запросу) — состояние переживает
  // перезагрузку страницы (localStorage), это чисто локальное удобство
  // ЭТОГО браузера, не серверные данные, поэтому не через /api. try/catch —
  // приватный режим/заблокированное хранилище не должны ронять сайдбар,
  // просто сворачивание не переживёт следующую загрузку.
  var SIDEBAR_COLLAPSED_KEY = 'reportsSidebarCollapsed';

  function isSidebarCollapsed() {
    try {
      return localStorage.getItem(SIDEBAR_COLLAPSED_KEY) === '1';
    } catch (e) {
      return false;
    }
  }

  function setSidebarCollapsed(collapsed) {
    var shell = document.getElementById('reports-shell');
    if (shell) shell.classList.toggle('sidebar-collapsed', collapsed);
    try {
      localStorage.setItem(SIDEBAR_COLLAPSED_KEY, collapsed ? '1' : '0');
    } catch (e) {
      // приватный режим/заблокированное хранилище — сворачивание отработает
      // в рамках текущей загрузки страницы, просто не запомнится на следующую
    }
    // Карту расходов под новую ширину .reports-main перерисует её
    // ResizeObserver (см. observeTreemapWidth) — отдельно ловить
    // transitionend сайдбара не нужно.
  }

  // Мобильная раскладка "Отчётов" (по прямому запросу — "адаптируй веб под
  // мобильную версию") — та же граница, что и @media (max-width: 720px) в
  // style.css: сайдбар там выдвижной, фильтр периода свёрнут в сводку.
  var MOBILE_LAYOUT_QUERY = '(max-width: 720px)';

  function isMobileLayout() {
    return window.matchMedia(MOBILE_LAYOUT_QUERY).matches;
  }

  function setMobileNavOpen(open) {
    var shell = document.getElementById('reports-shell');
    if (shell) shell.classList.toggle('nav-open', open);
  }

  // Свёрнут ли фильтр периода на десктопе (по прямому запросу — "сделай
  // фильтр сворачиваемым на вебе") — запоминается тем же приёмом, что и
  // свёрнутый сайдбар (isSidebarCollapsed). По умолчанию раскрыт, как и было
  // до сворачивания. На мобильной раскладке не читается и не пишется: там
  // панель всегда стартует свёрнутой и сама закрывается после применения.
  var FILTERS_COLLAPSED_KEY = 'reportsFiltersCollapsed';

  function isPeriodPanelOpenByDefault() {
    if (isMobileLayout()) return false;
    try {
      return localStorage.getItem(FILTERS_COLLAPSED_KEY) !== '1';
    } catch (e) {
      return true;
    }
  }

  function setPeriodPanelOpen(open) {
    var header = document.querySelector('.reports-header');
    if (!header) return;
    header.classList.toggle('filters-open', open);
    document.getElementById('period-summary-btn').setAttribute('aria-expanded', open ? 'true' : 'false');
    updateOpsSidebarStickyOffset(); // высота липкой шапки поменялась
    if (isMobileLayout()) return;
    try {
      localStorage.setItem(FILTERS_COLLAPSED_KEY, open ? '0' : '1');
    } catch (e) {
      // см. setSidebarCollapsed — просто не запомнится на следующую загрузку
    }
  }

  // После "Обновить"/быстрого периода — на мобильной панель закрываем (она
  // перекрывает отчёт), на десктопе оставляем как есть: там её свернули или
  // развернули сознательно.
  function closePeriodPanelOnMobile() {
    if (isMobileLayout()) setPeriodPanelOpen(false);
  }

  // Шапка "Отчётов" на телефоне (по прямому запросу — "фильтр дат занимает
  // много места и так и не прячется"): прокрутка вниз прячет липкую шапку
  // целиком и закрывает раскрытый фильтр, прокрутка вверх возвращает шапку;
  // тап мимо раскрытого фильтра тоже его закрывает. Слушатели — на window/
  // document, поэтому вешаются один раз на загрузку страницы, а не на каждый
  // renderReports() (тот зовут при каждом заходе на "Отчёты").
  var mobileHeaderWired = false;

  function wireMobileHeaderOnce() {
    if (mobileHeaderWired) return;
    mobileHeaderWired = true;
    var lastY = window.scrollY;

    window.addEventListener('scroll', function () {
      var header = document.querySelector('.reports-header');
      var y = window.scrollY;
      if (!header || !isMobileLayout()) { lastY = y; return; }
      if (Math.abs(y - lastY) < 8) return; // дрожание пальца — не повод дёргать шапку
      var hide = y > lastY && y > header.offsetHeight;
      header.classList.toggle('header-hidden', hide);
      if (hide && header.classList.contains('filters-open')) setPeriodPanelOpen(false);
      lastY = y;
    }, { passive: true });

    document.addEventListener('click', function (ev) {
      var header = document.querySelector('.reports-header');
      if (!header || !isMobileLayout() || !header.classList.contains('filters-open')) return;
      if (!header.contains(ev.target)) setPeriodPanelOpen(false);
    });
  }

  // Быстрые периоды мобильной панели фильтра (см. renderReports,
  // #period-presets) — [ключ, подпись]; границы считает periodPresetRange.
  var PERIOD_PRESETS = [
    ['month', 'Этот месяц'],
    ['prev-month', 'Прошлый месяц'],
    ['3m', '3 месяца'],
    ['12m', '12 месяцев'],
    ['year', 'Этот год']
  ];

  // [from, to] в "yyyy-mm-dd" — тот же формат, что у <input type="date">.
  // Конец — сегодня (кроме прошлого месяца), начало — первое число месяца,
  // тот же принцип, что и у дефолтного периода (defaultPeriodFromIso).
  function periodPresetRange(key) {
    var now = new Date();
    var today = isoDate(now);
    var y = now.getFullYear();
    var m = now.getMonth();
    switch (key) {
      case 'prev-month': return [isoDate(new Date(y, m - 1, 1)), isoDate(new Date(y, m, 0))];
      case '3m': return [isoDate(new Date(y, m - 2, 1)), today];
      case '12m': return [isoDate(new Date(y, m - 11, 1)), today];
      case 'year': return [isoDate(new Date(y, 0, 1)), today];
      default: return [isoDate(new Date(y, m, 1)), today];
    }
  }

  // Текст свёрнутой мобильной сводки фильтра + подсветка совпавшего
  // быстрого периода. Зовётся там, где фильтр ПРИМЕНЯЕТСЯ (refreshPeriod,
  // goToOperationsForCategory), а не на каждый 'change' поля: сводка
  // показывает то, по чему построены отчёты, а не недонабранные даты.
  function updatePeriodSummary() {
    var textEl = document.getElementById('period-summary-text');
    if (!textEl) return;
    var fromStr = document.getElementById('period-from').value;
    var toStr = document.getElementById('period-to').value;
    var groupText = pillPickerText('period-group').toLowerCase();
    var currency = document.getElementById('eq-currency').value;
    // Две версии: полная — на десктопе, короткая (год двумя цифрами, без
    // группировки) — на телефоне, где сводка стоит в одной строке с заголовком.
    var shortDate = function (iso) { return formatDate(iso).replace(iso.slice(0, 4), iso.slice(2, 4)); };
    textEl.innerHTML =
      '<span class="ps-full">' + escapeHtml(formatDate(fromStr) + ' – ' + formatDate(toStr) + ' · ' + groupText + ' · ' + currency) + '</span>' +
      '<span class="ps-short">' + escapeHtml(shortDate(fromStr) + '–' + shortDate(toStr) + ' · ' + currency) + '</span>';
    Array.prototype.forEach.call(document.querySelectorAll('#period-presets [data-preset]'), function (btn) {
      var range = periodPresetRange(btn.getAttribute('data-preset'));
      btn.classList.toggle('active', range[0] === fromStr && range[1] === toStr);
    });
  }

  // Стартовый экран после Google-логина (см. boot() — раньше здесь была
  // renderDashboard(), demo-CRUD "Кошельков"; убрана целиком, 2026-09-11,
  // см. её историю в git — кнопка "Настройки" ведёт на renderSettings()).
  // Читает currentUser МОДУЛЬНОЙ переменной (не параметром) — тем же
  // приёмом, что и "Назад" у renderAdmin(): к моменту вызова она уже
  // выставлена (только в boot(), из GET /auth/me).
  //
  // Баннер режима "Посмотреть как клиент" — показывается ТОЛЬКО пока
  // viewAsUser выставлен (см. её объявление и wireAdminViewAs). Пустая
  // строка вне этого режима — обычный вход на "Отчёты" не показывает
  // ничего лишнего в шапке, ни одна другая функция экрана не завязана на
  // присутствие/отсутствие баннера.
  function viewAsBannerHtml() {
    if (!viewAsUser) return '';
    return (
      '<div class="view-as-banner">' +
      'Вы просматриваете как <strong>' + escapeHtml(viewAsUser.email) + '</strong> — только чтение' +
      '<button type="button" class="btn btn-secondary" id="view-as-exit-btn">Завершить просмотр</button>' +
      '</div>'
    );
  }

  // Полноэкранный сайдбар-кабинет (servers/Design/.../Отчёты - веб.dc.html),
  // а не карточка по центру, как остальные экраны — body.reports-open (см.
  // style.css) переключает раскладку body/#app, setWide() её снимает у
  // любого другого экрана верхнего уровня.
  function renderReports() {
    document.body.classList.add('reports-open');
    reportsView = 'over';
    reportsHistory = []; // новый заход на "Отчёты" — прежняя история (если была) относится к уже снесённому DOM
    // Кэш ответов (см. fetchReport) — туда же: пока пользователь был на
    // "Кошельках", он мог добавить операцию/кошелёк, и старые числа этого
    // же периода больше не актуальны. "Назад" ВНУТРИ одного открытого
    // "Отчётов" по-прежнему восстанавливает без похода в сеть — сбрасывается
    // только САМ вход на "Отчёты", не каждый переход между их вкладками.
    reportsCache = {};
    // Снимок "Доступа и приглашений" (см. ниже) — та же логика, что и у
    // reportsCache выше: новый заход на "Отчёты" не должен показать состав
    // участников или только что созданную ссылку от ПРЕДЫДУЩЕГО захода.
    accessSnapshot = null;
    accessJustCreated = null;
    accessCopiedId = null;
    curCurrencyForm = null; // форма валюты прошлого захода (мог смениться и режим "Посмотреть как клиент") не переживает ухода
    curCurrencyIconPickerOpen = false;
    curIconQuery = '';
    curCurrenciesError = '';
    resetAi(); // незавершённый разбор прошлого захода снимается, карточка не переживает ухода
    eqCurrencyPlaceholderIso = eqCurrencyPlaceholder(); // см. applyCurrencyDirectory — заглушка ли ещё в #eq-currency
    // Сохранённое состояние — сразу в разметке, а не toggle-ом после вставки:
    // иначе при каждом заходе на "Отчёты" было бы видно, как свёрнутый
    // сайдбар на мгновение разворачивается и тут же сворачивается обратно
    // (CSS-transition играет на КАЖДОЕ изменение класса, а не только на
    // клик пользователя, см. setSidebarCollapsed).
    var collapsedClass = isSidebarCollapsed() ? ' sidebar-collapsed' : '';

    app.innerHTML =
      '<div class="reports-shell' + collapsedClass + '" id="reports-shell">' +
      '<aside class="reports-sidebar">' +
      '<div class="brand"><div class="brand-kicker">Кошельки</div><div class="brand-title">Отчёты</div></div>' +
      '<nav class="reports-nav">' + reportsNavHtml() + '</nav>' +
      '<div class="sidebar-footer">' +
      '<div class="user-card">' + avatarHtml(currentUser) +
      '<div class="user-info">' +
      '<div class="user-name">' + escapeHtml(currentUser.name) + '</div>' +
      roleBadgeHtml(currentUser.role) +
      '</div></div>' +
      '<button type="button" class="btn btn-secondary" id="settings-link-btn">Настройки</button>' +
      adminLinkButtonHtml(currentUser) +
      '<button type="button" class="btn btn-secondary" id="logout-btn">Выйти</button>' +
      '</div>' +
      '</aside>' +
      '<main class="reports-main">' +
      '<header class="reports-header' + (isPeriodPanelOpenByDefault() ? ' filters-open' : '') + '">' +
      viewAsBannerHtml() +
      '<div class="reports-header-top">' +
      '<button type="button" class="sidebar-toggle-btn" id="sidebar-toggle-btn" ' +
      'title="Свернуть/показать меню" aria-label="Свернуть/показать меню">☰</button>' +
      '<button type="button" class="reports-back-btn" id="reports-back-btn" hidden>← Назад</button>' +
      '<h1 id="reports-title"></h1>' +
      '</div>' +
      '<div class="reports-subtitle" id="reports-subtitle"></div>' +
      // Сводка фильтра (по прямому запросу — "фильтры дат на мобильной
      // плохи", потом "сделай фильтр сворачиваемым на вебе"): кнопка-строка
      // ("01.09.2026 – 10.10.2026 · по месяцам · USD"), по клику
      // сворачивает/раскрывает .reports-controls (см. setPeriodPanelOpen,
      // isPeriodPanelOpenByDefault). На узком экране контролы занимали
      // полэкрана липкой шапки — там панель стартует свёрнутой.
      '<button type="button" class="period-summary-btn" id="period-summary-btn" ' +
      'aria-expanded="' + (isPeriodPanelOpenByDefault() ? 'true' : 'false') + '" ' +
      'aria-controls="reports-controls">' +
      '<span class="period-summary-text" id="period-summary-text"></span>' +
      '<svg class="currency-picker-arrow" viewBox="0 0 10 6" width="10" height="6" aria-hidden="true">' +
      '<path d="M1 1l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.5" ' +
      'stroke-linecap="round" stroke-linejoin="round"/></svg>' +
      '</button>' +
      '<div class="reports-controls" id="reports-controls" style="margin-top:14px">' +
      // Быстрые периоды (см. PERIOD_PRESETS) — два date-пикера подряд
      // самый медленный способ выбрать "прошлый месяц", особенно на телефоне.
      '<div class="period-presets" id="period-presets">' +
      PERIOD_PRESETS.map(function (p) {
        return '<button type="button" class="ops-chip" data-preset="' + p[0] + '">' + escapeHtml(p[1]) + '</button>';
      }).join('') +
      '</div>' +
      // Пикер валюты — по прямому запросу ("флаг страны" в списке): обычный
      // <select> не умеет показывать иконку внутри <option> ни в одном
      // браузере, поэтому вместо него — кнопка + свой выпадающий список
      // (div'ы, не <option>), с флагом-иконкой у каждой строки. #eq-currency
      // — hidden input, единственный источник истины для остального кода
      // (eqCurrencyValue/captureReportsState/goReportsBack — ни один не
      // изменился, они как читали/писали #eq-currency.value, так и читают/
      // пишут, вне зависимости от того, что теперь стоит за этим id).
      // Список — заполняется loadCurrencies() из GET /api/reports/currencies
      // (справочник); стартовое значение — заглушка eqCurrencyPlaceholder()
      // (localStorage или EUR) — с ней "Отчёты" открываются сразу, не
      // дожидаясь ответа сети; выбор на сервере применяет applyCurrencyDirectory.
      '<div class="period-group-field eq-currency-field"><span>Валюта эквивалента</span>' +
      pillPickerHtml('eq-currency', eqCurrencyPillItems(eqCurrencyPlaceholderIso), eqCurrencyPlaceholderIso,
        { placeholder: eqCurrencyPlaceholderIso }) +
      eqCurrencySaveErrorHtml('currency-save-error') +
      '</div>' +
      '<label>С<input type="date" id="period-from" value="' + (periodPreferenceFrom() || defaultPeriodFromIso()) + '"></label>' +
      '<label>По<input type="date" id="period-to" value="' + (periodPreferenceTo() || defaultPeriodToIso()) + '"></label>' +
      // Период группировки графиков (по прямому запросу, 2026-09-11) — один
      // на все три графика, что раньше молча жили каждый на своём
      // фиксированном окне (12/24 месяца), не на выбранном периоде: "Обзор"
      // (renderOverviewMonthlyChart), "Динамика" (renderDynamicsChart) и
      // "Категории во времени" (renderCatsChart) теперь строятся по
      // одинаковым бакетам (см. buildBuckets/groupByValue ниже), длина
      // которых — это самое поле, а окно — сам period-from/-to, а не
      // отдельная "витрина".
      '<div class="period-group-field"><span>Группировка</span>' + pillSelectHtml('period-group',
        ['day', 'week', 'month', 'year'].map(function (v) {
          var titles = { day: 'По дням', week: 'По неделям', month: 'По месяцам', year: 'По годам' };
          return '<option value="' + v + '"' + (v === (periodPreferenceGroupBy() || 'month') ? ' selected' : '') + '>' +
            titles[v] + '</option>';
        }).join('')) + '</div>' +
      '<button type="button" class="btn" id="period-refresh-btn">Обновить</button>' +
      '</div>' +
      '</header>' +
      '<div class="reports-body">' +
      '<div id="view-over">' +
      '<div class="kpi-grid" id="overview-kpis"><p class="sub">Загрузка…</p></div>' +
      // График "Расход и доход" — на всю ширину страницы, не в
      // overview-grid-2 (два столбца по половине): раньше он всегда был "по
      // месяцу" (12 узких столбцов, в половину ширины помещался легко) — с
      // группировкой по дням/неделям на широком периоде столбцов может быть
      // сотни, в половине экрана они превращались в нечитаемую кашу (по
      // прямому запросу — "график теперь может быть большим — широким,
      // мешается").
      '<section class="report-section">' +
      '<div class="section-head"><h2 id="overview-monthly-title">Расход и доход</h2>' +
      '<button type="button" class="link-btn" id="overview-dyn-link">Вся динамика →</button></div>' +
      '<div id="overview-monthly-chart"><p class="sub">Загрузка…</p></div>' +
      '</section>' +
      '<div class="overview-grid-2">' +
      '<section class="report-section">' +
      '<div class="section-head"><h2>Структура</h2>' +
      '<button type="button" class="link-btn" id="overview-struct-link">Подробно →</button></div>' +
      '<div id="overview-mini-structure"><p class="sub">Загрузка…</p></div>' +
      '</section>' +
      '<section class="report-section">' +
      '<h2>По дням недели</h2>' +
      '<div id="overview-weekday-chart"><p class="sub">Загрузка…</p></div>' +
      '</section>' +
      '</div>' +
      // "Что изменилось" — по прямому запросу (2026-09-12) снова внизу
      // "Обзора": ей в принципе нечего показывать без периода сравнения
      // (см. ветку !cmpRange ниже), так что наверху страницы она чаще всего
      // просто просила выбрать сравнение — вниз, под то, что уже видно сразу.
      '<section class="report-section">' +
      '<div class="section-head"><h2>Что изменилось сильнее всего</h2>' +
      '<button type="button" class="link-btn" id="overview-all-changes" hidden>Все изменения →</button>' +
      cmpPillHtml('structure-cmp-mode') + '</div>' +
      '<div id="overview-moves"><p class="sub">Загрузка…</p></div>' +
      '</section>' +
      '</div>' +
      '<div id="view-ops" hidden>' +
      '<div class="ops-grid">' +
      '<div class="ops-main">' +
      '<section class="report-section ops-toolbar">' +
      '<div class="ops-search-row">' +
      '<input type="text" id="ops-search" placeholder="Место, статья, кошелёк">' +
      '<button type="button" class="btn ops-add-btn" id="ops-add-btn">+ Операция</button>' +
      '</div>' +
      '<div class="ai-status ai-status-done ops-flash" id="ops-flash" hidden></div>' +
      '<div id="ops-filters"></div>' +
      '</section>' +
      '<section class="report-section"><div id="ops-list"><p class="sub">Загрузка…</p></div></section>' +
      '</div>' +
      '<div class="ops-sidebar" id="ops-sidebar"></div>' +
      '</div>' +
      // Форма «+ Операция» (add-manual-operation): внутри своего вида, а не в
      // скрытом чужом — модальное окно в display:none-предке не рисуется.
      '<dialog id="op-dialog" class="cur-dialog op-dialog" aria-label="Новая операция"></dialog>' +
      '</div>' +
      '<div id="view-struct" hidden>' +
      '<div class="structure-grid">' +
      '<section class="report-section">' +
      '<h2>Карта расходов</h2>' +
      '<div class="treemap-container" id="structure-treemap"><p class="sub">Загрузка…</p></div>' +
      '<div class="treemap-note" id="structure-treemap-note"></div>' +
      '</section>' +
      '<section class="report-section">' +
      '<h2>Категории</h2>' +
      '<div id="structure-result"><p class="sub">Загрузка…</p></div>' +
      '</section>' +
      '</div>' +
      '</div>' +
      '<div id="view-dyn" hidden>' +
      '<section class="report-section">' +
      '<h2 id="dyn-chart-title">Расход и доход</h2>' +
      '<div id="dyn-chart"><p class="sub">Загрузка…</p></div>' +
      '</section>' +
      '<div class="overview-grid-2">' +
      '<section class="report-section" id="dyn-selected"><p class="sub">Загрузка…</p></section>' +
      '<section class="report-section">' +
      '<h2>Год к году</h2>' +
      '<div id="dyn-years"><p class="sub">Загрузка…</p></div>' +
      '</section>' +
      '</div>' +
      '</div>' +
      '<div id="view-cats" hidden>' +
      '<section class="report-section">' +
      '<div id="cats-chart"><p class="sub">Загрузка…</p></div>' +
      '</section>' +
      '<section class="report-section">' +
      '<h2>Категории</h2>' +
      '<div class="wallet-search-row"><input type="text" id="cats-search" placeholder="Найти категорию"></div>' +
      '<div class="cats-cards-grid" id="cats-cards"><p class="sub">Загрузка…</p></div>' +
      '</section>' +
      '</div>' +
      // Первая волна новых отчётов (reports-flow-and-rhythm): «Поток денег»,
      // «Крупнейшие траты», «Календарь трат», «Темп месяца».
      '<div id="view-flow" hidden>' +
      '<section class="report-section"><div id="flow-body"><p class="sub">Загрузка…</p></div></section>' +
      '</div>' +
      '<div id="view-top" hidden>' +
      '<section class="report-section"><div id="top-body"><p class="sub">Загрузка…</p></div></section>' +
      '</div>' +
      '<div id="view-cal" hidden>' +
      '<section class="report-section"><div id="cal-body"><p class="sub">Загрузка…</p></div></section>' +
      '</div>' +
      '<div id="view-pace" hidden>' +
      '<section class="report-section"><div id="pace-body"><p class="sub">Загрузка…</p></div></section>' +
      '</div>' +
      '<div id="view-heat" hidden>' +
      '<section class="report-section"><div id="heat-body"><p class="sub">Загрузка…</p></div></section>' +
      '</div>' +
      '<div id="view-rhythm" hidden>' +
      '<section class="report-section"><div id="rhythm-body"><p class="sub">Загрузка…</p></div></section>' +
      '</div>' +
      '<div id="view-change" hidden>' +
      '<section class="report-section"><div class="section-head"><h2>Сравнение периодов</h2>' + cmpPillHtml('change-cmp-mode') + '</div><div id="change-body"><p class="sub">Загрузка…</p></div></section>' +
      '</div>' +
      '<div id="view-check" hidden>' +
      '<section class="report-section"><div class="section-head"><h2>Сравнение периодов</h2>' + cmpPillHtml('check-cmp-mode') + '</div><div id="check-body"><p class="sub">Загрузка…</p></div></section>' +
      '</div>' +
      '<div id="view-wal" hidden>' +
      '<div class="kpi-grid" id="wallet-kpis"><p class="sub">Загрузка…</p></div>' +
      '<section class="report-section">' +
      '<div class="wallet-search-row">' +
      '<input type="text" id="wallet-search" placeholder="Кошелёк, тип или валюта (например EUR)">' +
      '<label class="wallet-hide-arch"><input type="checkbox" id="wallet-hide-archived"' +
      (walletHideArchived() ? ' checked' : '') + '> Скрыть архивные</label>' +
      '</div>' +
      '<div class="wallet-table-head" id="wallet-table-head">' +
      '<span></span>' +
      '<span class="wallet-sort-th" data-sort-key="name">Кошелёк<span class="wallet-sort-arrow"></span></span>' +
      '<span>12 месяцев</span>' +
      '<span class="wallet-sort-th" data-sort-key="startEqNum">На начало<span class="wallet-sort-arrow"></span></span>' +
      '<span class="wallet-sort-th" data-sort-key="inEqNum">Пришло<span class="wallet-sort-arrow"></span></span>' +
      '<span class="wallet-sort-th" data-sort-key="outEqNum">Ушло<span class="wallet-sort-arrow"></span></span>' +
      '<span class="wallet-sort-th" data-sort-key="endEqNum">На конец<span class="wallet-sort-arrow"></span></span>' +
      '</div>' +
      '<div id="wallet-table"><p class="sub">Загрузка…</p></div>' +
      '</section>' +
      '<section class="report-section" id="wallet-currencies-section" hidden>' +
      '<h2>Состояние по валюте</h2>' +
      '<div class="wallet-currencies-grid" id="wallet-currencies"></div>' +
      '</section>' +
      '</div>' +
      '<div id="view-cap" hidden>' +
      '<div class="kpi-grid" id="capital-kpis"><p class="sub">Загрузка…</p></div>' +
      '<section class="report-section"><div id="capital-table"></div></section>' +
      '</div>' +
      '<div id="view-cur" hidden>' +
      '<div id="cur-root"><p class="sub">Загрузка…</p></div>' +
      // Вне #cur-root (currency-form-ux D2): renderCurList его не пересоздаёт.
      '<dialog id="cur-currency-dialog" class="cur-dialog" aria-label="Валюта"></dialog>' +
      '</div>' +
      '<div id="view-acc" hidden>' +
      '<div id="access-root"><p class="sub">Загрузка…</p></div>' +
      // Вне #access-root: тот перерисовывается целиком на каждое действие
      // (копирование ссылки, смена роли в форме) и затёр бы QR и опрос.
      // Для всех, не только владельца: бот подключается к СВОЕМУ аккаунту.
      '<section class="access-card access-telegram-card">' +
      '<h2>Telegram-бот</h2>' +
      '<p class="sub" style="margin:4px 0 14px">Писать траты сообщением и спрашивать про кошельки. ' +
      'Бот видит отчёты и может только добавлять траты — править и удалять операции он не умеет. ' +
      'Отключить его можно здесь в любой момент.</p>' +
      '<div id="telegram-root"><p class="sub">Загрузка…</p></div>' +
      '</section>' +
      '</div>' +
      '<div id="view-icons" hidden>' +
      '<div id="icons-root"><p class="sub">Загрузка…</p></div>' +
      '</div>' +
      '<div id="view-ai" hidden>' +
      '<div id="ai-root"></div>' +
      '<div id="st-root"></div>' +
      '</div>' +
      '<div id="view-docs" hidden>' +
      '<div id="docs-root"></div>' +
      '</div>' +
      '</div>' +
      '</main>' +
      mobileTabbarHtml() +
      // Затемнение под шторкой "Ещё" — только на мобильной раскладке
      // (style.css), тап по нему закрывает шторку.
      '<div class="reports-backdrop" id="reports-backdrop"></div>' +
      '</div>';

    switchReportsView(reportsView); // проставляет заголовок/активный пункт — саму разметку уже вставили выше
    wireAvatarFallback(currentUser);
    // На мобильной раскладке ☰ не сворачивает сайдбар (его там и так нет в
    // потоке), а выдвигает его поверх контента — и это состояние НЕ
    // запоминается: открытое меню после перезагрузки на телефоне только мешало бы.
    document.getElementById('sidebar-toggle-btn').addEventListener('click', function () {
      if (isMobileLayout()) setMobileNavOpen(!document.getElementById('reports-shell').classList.contains('nav-open'));
      else setSidebarCollapsed(!isSidebarCollapsed());
    });
    document.getElementById('reports-backdrop').addEventListener('click', function () { setMobileNavOpen(false); });
    document.getElementById('period-summary-btn').addEventListener('click', function () {
      setPeriodPanelOpen(!document.querySelector('.reports-header').classList.contains('filters-open'));
    });
    Array.prototype.forEach.call(document.querySelectorAll('#period-presets [data-preset]'), function (btn) {
      btn.addEventListener('click', function () {
        var range = periodPresetRange(btn.getAttribute('data-preset'));
        document.getElementById('period-from').value = range[0];
        document.getElementById('period-to').value = range[1];
        persistPeriodPreference();
        closePeriodPanelOnMobile();
        refreshPeriod();
      });
    });

    document.getElementById('settings-link-btn').addEventListener('click', renderSettings);
    document.getElementById('logout-btn').addEventListener('click', function () {
      fetch('/auth/logout', { method: 'POST', credentials: 'include' }).then(function () {
        viewAsUser = null; // не переживает выход — следующий вход (даже другим человеком) не должен унаследовать чужой режим просмотра
        chatForget(); // лента чата тоже (add-web-chat)
        resetEqCurrencySession(); // следующий вход снова начинает с выбора на сервере
        renderLogin();
      });
    });
    if (currentUser.role === 'admin') {
      document.getElementById('admin-link-btn').addEventListener('click', renderAdmin);
    }
    // Кнопка баннера viewAsBannerHtml() — есть в разметке, только когда
    // viewAsUser выставлен (см. её текст выше), поэтому getElementById
    // безопасно вернёт null в обычном режиме, addEventListener на null не
    // навешивается.
    var viewAsExitBtn = document.getElementById('view-as-exit-btn');
    if (viewAsExitBtn) {
      viewAsExitBtn.addEventListener('click', function () {
        viewAsUser = null;
        renderAdmin(); // назад к таблице пользователей, откуда и зашли
      });
    }
    Array.prototype.forEach.call(document.querySelectorAll('.nav-item[data-view]'), function (btn) {
      btn.addEventListener('click', function () {
        switchReportsView(btn.getAttribute('data-view'));
        setMobileNavOpen(false); // выбрали пункт — выдвижное меню больше не нужно (на десктопе no-op)
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('.mobile-tab[data-tab]'), function (btn) {
      btn.addEventListener('click', function () {
        switchReportsView(btn.getAttribute('data-tab'));
        setMobileNavOpen(false);
        window.scrollTo(0, 0);
      });
    });
    document.getElementById('mobile-more-btn').addEventListener('click', function () {
      setMobileNavOpen(!document.getElementById('reports-shell').classList.contains('nav-open'));
    });
    wireMobileHeaderOnce();

    wireOpsEvents();
    wireOpDialog();
    wireOpsInfiniteScroll();
    wireCatsEvents();
    wireWave1Events();
    wireWave2Events();
    wireWalletEvents();
    wireCapitalEvents();
    wireCurEvents();
    wireAccessEvents();

    // Персист дат при РУЧНОМ выборе в самих полях (см. setPeriodPreference
    // выше) — 'change', не 'input': тот же момент, когда пользователь
    // закрыл date-picker/закончил ввод, что и у нативного поведения поля.
    // Программные изменения .value (drill-down по графику в конкретный
    // месяц, captureReportsState/goReportsBack — "Назад" на прежний фильтр)
    // событие 'change' не диспатчат, поэтому естественно не перетирают этим
    // сохранённый ручной выбор.
    function persistPeriodPreference() {
      setPeriodPreference(
        document.getElementById('period-from').value,
        document.getElementById('period-to').value,
        groupByValue()
      );
    }
    document.getElementById('period-from').addEventListener('change', persistPeriodPreference);
    document.getElementById('period-to').addEventListener('change', persistPeriodPreference);
    // Группировка графиков — тоже персист + сразу refreshPeriod() (не только
    // при "Обновить"): смена этого поля меняет форму ВСЕХ трёх графиков
    // (Обзор/Динамика/Категории), ждать отдельного клика незачем, тот же
    // приём, что и у structure-cmp-mode ниже.
    document.getElementById('period-group').addEventListener('change', function () {
      persistPeriodPreference();
      refreshPeriod();
    });

    // "Обновить" — ЕДИНСТВЕННОЕ место, где кэш (см. fetchReport) намеренно
    // сбрасывается целиком перед новым refreshPeriod(): по прямому запросу,
    // "перезапрос только по кнопке обновить". Смена самого фильтра
    // (period-from/to, eq-currency, cmp-mode) кэш не трогает — ей и не
    // нужно, другие значения полей сами дают другой ключ кэша (см. cacheKey
    // в fetchReport), первый запрос под них в любом случае уйдёт в сеть.
    // Справочник валют перечитывается тут же (wallet-web#12): «Обновить»
    // пользователь понимает как «всё заново», а флаг «В эквиваленте»,
    // снятый на телефоне, иначе дошёл бы до пикеров только при новом входе
    // в «Отчёты». Порядок — как при входе: loadCurrencies(), затем
    // refreshPeriod().
    document.getElementById('period-refresh-btn').addEventListener('click', function () {
      reportsCache = {};
      closePeriodPanelOnMobile();
      loadCurrencies();
      refreshPeriod();
    });
    // Смена режима сравнения — тоже полный refreshPeriod() (он сам зовёт
    // refreshStructure() в конце): KPI-чипы и "Что изменилось" на "Обзоре"
    // зависят от cmp-периода не меньше, чем "Структура" — раньше, когда
    // cmp-mode влиял только на "Структуру", здесь звался один refreshStructure(),
    // но теперь пересчитывать нужно оба экрана разом. Кэш здесь НЕ сбрасывается
    // (в отличие от "Обновить" выше) — новый cmp_from/cmp_to и так не совпадёт
    // с уже закэшированным ключом, а всё, что от cmp-режима не зависит
    // (график по месяцам, "Список операций", "Категории"...), заново
    // перезапрашивать незачем.
    wireCmpPills();

    document.getElementById('overview-struct-link').addEventListener('click', function () {
      pushReportsHistory();
      switchReportsView('struct');
    });
    document.getElementById('structure-result').addEventListener('click', function (ev) {
      var b = ev.target.closest ? ev.target.closest('[data-pace-cat]') : null;
      if (!b) return;
      pushReportsHistory();
      paceCat = b.getAttribute('data-pace-cat');
      paceKeepCat = true;
      paceApplyCat();
      switchReportsView('pace');
      paceKeepCat = false;
    });
    document.getElementById('overview-all-changes').addEventListener('click', function () {
      pushReportsHistory();
      switchReportsView('change');
    });
    document.getElementById('overview-dyn-link').addEventListener('click', function () {
      pushReportsHistory();
      switchReportsView('dyn');
    });
    document.getElementById('reports-back-btn').addEventListener('click', goReportsBack);

    wireCurrencyPicker();
    loadCurrencies();
    refreshPeriod();
    // Вне refreshPeriod() специально — ни "Курсы валют", ни "Доступ и
    // приглашения" не зависят от периода/валюты эквивалента, пересчитывать
    // их на каждую смену дат или клик "Обновить" незачем.
    refreshCurrencyPairs();
    refreshAccess();
    telegramJustLinked = false; // «Готово — подключён» — только сразу после подключения
    refreshTelegram();
    refreshIcons();
    renderAiRoot();
    refreshAiStatus();
    // Новое открытие «Отчётов» — новый экран «Справки»: прежний вопрос и
    // ответ (и запрос в полёте) не переживают закрытие.
    docsReset();
    refreshDocsStatus();
    updateOpsSidebarStickyOffset();
    wireOpsSidebarStickyResize();
  }

  // Сайдбар "Списка операций" липнет под шапкой при прокрутке (по прямому
  // запросу — "если прокручиваем вниз, оно должно быть видно"), а не
  // прокручивается вместе со страницей и не пропадает за верхним краем.
  // Высота .reports-header — НЕ константа (перенос .reports-controls на
  // узком экране её меняет), чистым CSS без замера не подогнать — отсюда
  // JS, который выставляет её как CSS-переменную --reports-header-h, а
  // .ops-sidebar (см. style.css) уже сам строит top/max-height через
  // calc(). max-height + overflow-y: auto там же — тот самый оговорённый
  // случай "сайдбар глубже окна": тогда он не перекрывает соседей, а
  // прокручивается внутри своих границ, не вместе со страницей.
  function updateOpsSidebarStickyOffset() {
    var headerEl = document.querySelector('.reports-header');
    if (!headerEl) return; // "Отчёты" сейчас не показаны (ушли на "Кошельки"/админку)
    document.documentElement.style.setProperty('--reports-header-h', headerEl.offsetHeight + 'px');
  }

  // Один слушатель на всю жизнь SPA (тот же приём, что и
  // wireCurrencyPickerOutsideClick) — resize не привязан к конкретному
  // заходу на "Отчёты", а сама функция выше безопасно no-op, если их сейчас
  // нет на экране.
  var opsSidebarStickyResizeWired = false;
  function wireOpsSidebarStickyResize() {
    if (opsSidebarStickyResizeWired) return;
    opsSidebarStickyResizeWired = true;
    window.addEventListener('resize', updateOpsSidebarStickyOffset);
  }

  // Ровно один accept-запрос на загрузку страницы (не на каждый заход в
  // "Отчёты") — token уже потреблён сервером после первого успеха (см.
  // wallet-api openapi.yaml, POST /api/invites/accept, "одноразово"), а
  // clearPendingInviteToken() убирает его из localStorage сразу после ЛЮБОГО
  // исхода (включая 409/410) — исход, даже неудачный, окончателен, повторный
  // показ той же ошибки при следующей загрузке не добавил бы ничего нового.
  function acceptPendingInviteIfAny() {
    var token = getPendingInviteToken();
    if (!token) return Promise.resolve();

    function accept(replaceEmptyLedger) {
      return apiJson('/api/invites/accept', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: token, replace_empty_ledger: replaceEmptyLedger }),
      });
    }

    function acceptedAlert(result) {
      if (result) window.alert('Приглашение принято — теперь у вас есть доступ к этому кошельку.');
    }

    return accept(false)
      .then(function (result) {
        clearPendingInviteToken();
        acceptedAlert(result);
      })
      .catch(function (err) {
        // Свой кошелёк пуст (ни одной записи, других участников нет) —
        // заменить его приглашённым можно без потерь, но только с явного
        // согласия: сервер удалит пустой кошелёк и примет приглашение одной
        // транзакцией (wallet-api README, "Доступ и приглашения").
        if (err.status === 409 && err.body && err.body.ledger_empty) {
          var replace = window.confirm(
            'У вас уже есть свой кошелёк, но он пуст. Удалить его и присоединиться ' +
              'к кошельку, в который вас пригласили?'
          );
          if (replace) {
            return accept(true)
              .then(function (result) {
                clearPendingInviteToken();
                acceptedAlert(result);
              })
              .catch(function (retryErr) {
                clearPendingInviteToken();
                reportAcceptError(retryErr);
              });
          }
        }
        clearPendingInviteToken();
        reportAcceptError(err);
      });

    function reportAcceptError(err) {
      // 409 — самая частая и самая непрозрачная причина ("почему я не вижу
      // операций владельца?"): у принимающего уже есть свой кошелёк, и
      // приглашение НЕ применилось (см. invites_repo::accept_invite,
      // AcceptStatus::kAlreadyHasLedger — ссылка при этом остаётся рабочей
      // для кого-то другого). Сюда попадаем, если кошелёк не пуст или
      // пользователь отказался заменить пустой.
      if (err.status === 409) {
        var why = err.body && err.body.ledger_empty
          ? 'у вас уже есть свой кошелёк'
          : 'у вас уже есть свой кошелёк с записями — заменить его приглашённым нельзя';
        window.alert(
          'Приглашение не применено: ' + why + ', поэтому вы продолжите видеть ' +
            'только свои операции, а не операции владельца приглашения. Ссылка ещё ' +
            'действительна и её можно передать тому, у кого своего кошелька нет.'
        );
        return;
      }
      if (err.status === 410) {
        window.alert(
          'Не удалось принять приглашение: ссылка больше не действует ' +
            '(уже использована, отозвана или истёк срок действия). Попросите ' +
            'владельца прислать новую.'
        );
        return;
      }
      window.alert('Не удалось принять приглашение: ' + err.message);
    }
  }

  // ===== Бейдж версии (openspec/changes/service-versions) =====
  // «web <build>» в правом нижнем углу всех экранов. Кнопка живёт вне #app
  // (index.html), поэтому перерисовки экранов через app.innerHTML её не
  // трогают. Версия веба — публичный /version.json (nginx, тот же файл, что
  // /version), один раз при загрузке; нет ответа — бейджа нет. Подсказка:
  // у admin — сводка GET /api/versions гейтвея, новый запрос на каждое
  // открытие; у остальных и на экране входа — одна строка веба. Роль — из
  // currentUser в момент открытия, так что вход/выход ничего не переподписывают.
  var versionBadge = document.getElementById('version-badge');
  var webVersion = null; // ответ /version.json
  var versionTip = null; // открытая подсказка (div в body) или null
  // Номер открытия: ответ /api/versions, пришедший после закрытия или к
  // предыдущему открытию, отбрасывается.
  var versionTipSeq = 0;
  // Открыта тапом/кликом — не закрывается уходом курсора, только Esc,
  // кликом вне, повторным тапом или потерей фокуса.
  var versionTipPinned = false;
  var versionTipHovered = false;

  function versionStartedAt(iso) {
    var d = iso ? new Date(iso) : null;
    if (!d || isNaN(d.getTime())) return '—';
    function p(n) { return (n < 10 ? '0' : '') + n; }
    return p(d.getDate()) + '.' + p(d.getMonth() + 1) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }

  function versionRowHtml(s) {
    var name = '<td>' + escapeHtml(s.service || '—') + '</td>';
    if (s.error) return '<tr>' + name + '<td colspan="3" class="vt-err">нет ответа</td></tr>';
    return (
      '<tr>' + name +
      '<td>' + escapeHtml(s.build || '—') + '</td>' +
      '<td class="vt-mono">' + escapeHtml(s.git_commit ? String(s.git_commit).slice(0, 7) : '—') + '</td>' +
      '<td>' + escapeHtml(versionStartedAt(s.started_at)) + '</td></tr>'
    );
  }

  function versionTipHtml(title, rows, note) {
    return (
      '<div class="vt-title">' + escapeHtml(title) + '</div>' +
      (rows.length
        ? '<table><thead><tr><th>Сервис</th><th>Сборка</th><th>Коммит</th><th>Запущен</th></tr></thead><tbody>' +
          rows.map(versionRowHtml).join('') + '</tbody></table>'
        : '') +
      (note ? '<div class="vt-note">' + escapeHtml(note) + '</div>' : '')
    );
  }

  // Над бейджем, вплотную (без зазора — иначе курсор по пути к подсказке
  // «уходил» бы с обоих и она закрывалась), правым краем по бейджу.
  function placeVersionTip() {
    var r = versionBadge.getBoundingClientRect();
    versionTip.style.right = Math.max(8, window.innerWidth - r.right) + 'px';
    versionTip.style.bottom = window.innerHeight - r.top + 'px';
  }

  function openVersionTip() {
    if (versionTip || !webVersion) return;
    var seq = ++versionTipSeq;
    versionTip = document.createElement('div');
    versionTip.className = 'version-tip';
    versionTip.id = 'version-tip';
    versionTip.setAttribute('role', 'tooltip');
    versionTip.addEventListener('pointerenter', function () { versionTipHovered = true; });
    versionTip.addEventListener('pointerleave', function (e) {
      versionTipHovered = false;
      if (e.pointerType === 'mouse' && !versionTipPinned && !versionBadge.contains(e.relatedTarget)) {
        closeVersionTip();
      }
    });
    versionBadge.setAttribute('aria-expanded', 'true');
    versionBadge.setAttribute('aria-describedby', 'version-tip');
    document.body.appendChild(versionTip);

    if (!(currentUser && currentUser.role === 'admin')) {
      versionTip.innerHTML = versionTipHtml('Версия', [webVersion]);
      placeVersionTip();
      return;
    }
    versionTip.innerHTML = versionTipHtml('Версии сервисов', [], 'Загрузка…');
    placeVersionTip();
    apiFetch('/api/versions', { credentials: 'include' })
      .then(function (res) {
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.json();
      })
      .then(function (data) {
        if (seq !== versionTipSeq || !versionTip) return;
        versionTip.innerHTML = versionTipHtml('Версии сервисов', (data && data.services) || []);
        placeVersionTip();
      })
      .catch(function () {
        if (seq !== versionTipSeq || !versionTip) return;
        versionTip.innerHTML = versionTipHtml('Версии сервисов', [webVersion], 'Сводка версий недоступна');
        placeVersionTip();
      });
  }

  function closeVersionTip() {
    if (!versionTip) return;
    versionTipSeq++;
    versionTip.parentNode.removeChild(versionTip);
    versionTip = null;
    versionTipPinned = false;
    versionTipHovered = false;
    versionBadge.setAttribute('aria-expanded', 'false');
    versionBadge.removeAttribute('aria-describedby');
  }

  function initVersionBadge() {
    if (!versionBadge) return;
    // Мышь: наведение открывает, уход с бейджа и подсказки — закрывает.
    versionBadge.addEventListener('pointerenter', function (e) {
      if (e.pointerType === 'mouse') openVersionTip();
    });
    versionBadge.addEventListener('pointerleave', function (e) {
      if (e.pointerType !== 'mouse' || versionTipPinned) return;
      if (versionTip && versionTip.contains(e.relatedTarget)) return;
      closeVersionTip();
    });
    // Тап/клик закрепляет открытую подсказку, повторный — закрывает.
    // Фокус (Tab, а на телефоне — тот же тап) открывает раньше click,
    // поэтому «открыта, но не закреплена» здесь — значит, закрепить.
    versionBadge.addEventListener('click', function () {
      if (versionTip && versionTipPinned) {
        closeVersionTip();
        return;
      }
      openVersionTip();
      versionTipPinned = true;
    });
    versionBadge.addEventListener('focus', openVersionTip);
    versionBadge.addEventListener('blur', function () {
      if (!versionTipHovered) closeVersionTip();
    });
    document.addEventListener('keydown', function (e) {
      if (versionTip && (e.key === 'Escape' || e.key === 'Esc')) closeVersionTip();
    });
    // Клик/тап вне — закрыть, но сам клик не гасить: он дойдёт до того, во
    // что попал (capture — чтобы закрыться раньше, чем обработчик цели
    // перерисует экран).
    document.addEventListener(
      'click',
      function (e) {
        if (versionTip && !versionTip.contains(e.target) && !versionBadge.contains(e.target)) closeVersionTip();
      },
      true
    );
    window.addEventListener('resize', function () {
      if (versionTip) placeVersionTip();
    });

    fetch('/version.json', { cache: 'no-store' })
      .then(function (res) {
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.json();
      })
      .then(function (v) {
        if (!v || !(v.build || v.version)) return;
        webVersion = v;
        versionBadge.textContent = 'web ' + (v.build || v.version);
        versionBadge.hidden = false;
      })
      .catch(function () {
        // Нет версии — нет бейджа, остальной экран работает как раньше.
      });
  }

  // --- Чат «Спросить» (openspec add-web-chat) --------------------------------
  // Вопросы о кошельке своими словами: задание `chat` в wallet-ai, данные
  // модель берёт через wallet-mcp (wallet-ai/openspec/specs/ai-chat).
  //
  // Свой корень #chat-root в <body>, рядом с #app (D1): экраны верхнего
  // уровня перезаписывают app.innerHTML целиком и унесли бы окно с лентой.
  // Состояние — один объект chat (D2), окно рисуется из него; лента,
  // conversation_id и идущее задание живут в sessionStorage (D4), поэтому
  // переживают смену экрана и F5, но не закрытие вкладки и не «Выйти».
  // Ожидание ответа не привязано к окну (D3): ответ в свёрнутое окно
  // записывается в ленту и зажигает точку на кнопке. Устаревание попытки —
  // только по chatSeq («Новый диалог», «Выйти», смена пользователя).
  var CHAT_STORE_KEY = 'wallet.chat.v1';
  var CHAT_MAX_MESSAGES = 50;
  var CHAT_TEXT_MAX_BYTES = 1000; // предел input.text в wallet-ai (ChatInput)
  var CHAT_WAIT_LIMIT_MS = 150000; // как у бота: после — DELETE и «не успел»
  var CHAT_STALE_MS = 30 * 60 * 1000; // AI_CHAT_HISTORY_TTL_SECS wallet-ai
  var CHAT_PROVIDER_TITLE = { lmstudio: 'LM Studio', claude: 'Claude' };
  var CHAT_HINT = 'Спросите про траты, доходы и балансы: «сколько за няню в октябре?», ' +
    '«сравни продукты с прошлым месяцем».';
  var CHAT_TEXT = {
    providerUnavailable: 'Выбранный ИИ сейчас недоступен. Сменить его можно командой /ai в Telegram-боте.',
    off: 'ИИ сейчас выключен.',
    busy: 'ИИ занят, попробуйте через минуту.',
    noData: 'Не удалось получить данные кошелька, попробуйте позже.',
    refused: 'ИИ не стал отвечать на этот вопрос.',
    timeout: 'ИИ не успел ответить, попробуйте позже.',
    network: 'Не удалось связаться с ИИ, проверьте соединение.',
    generic: 'ИИ не смог ответить, попробуйте позже.',
    stale: 'Прошло больше 30 минут — ИИ не помнит вопросы выше.',
    tooLong: 'Вопрос длиннее 1000 байт — сократите его.',
  };

  var chatAvailable = false; // GET /api/ai/status объявил chat, не режим просмотра
  var chatRoot = null;
  var chatSeq = 0;
  var chatPosting = false; // POST задания в пути — второй не создаём (двойной клик)
  var chatPollingJob = null; // job_id, по которому сейчас идёт long-poll или поток
  // Ответ по мере генерации (openspec chat-live-reply): в sessionStorage не
  // сохраняется — после F5 поток читается с начала журнала.
  var CHAT_STREAM_MAX_RECONNECTS = 3; // закрытий потока подряд без новых событий
  var CHAT_DOTS = ['.', '..', '…'];
  var chatLive = { text: '', tool: false, dots: 2 }; // 2 — «Думаю…», как до потока
  var chatDotsTimer = null;
  var chatModelTitle = null; // «Модель: …»; null — не прочитана
  var chatModelRequested = false;
  var chat = chatEmptyState(null);

  function chatNewConversationId() {
    return 'web-' + uuidV4(); // [A-Za-z0-9_:-]{1,64}, см. ChatInput wallet-ai
  }

  function chatEmptyState(user) {
    return {
      user: user, open: false, conversationId: chatNewConversationId(), messages: [],
      pending: null, // {jobId|null, startedAt, key}
      lastAnswerAt: 0, unread: false,
    };
  }

  function chatUtf8Bytes(s) {
    return unescape(encodeURIComponent(s)).length;
  }

  // Окно (open) не сохраняется: после F5 оно свёрнуто. try/catch — приватный
  // режим или заблокированное хранилище просто теряют ленту при F5.
  function chatSave() {
    if (!chat.user) return;
    chat.messages = chat.messages.slice(-CHAT_MAX_MESSAGES);
    try {
      sessionStorage.setItem(CHAT_STORE_KEY, JSON.stringify({
        user: chat.user, conversationId: chat.conversationId, messages: chat.messages,
        pending: chat.pending, lastAnswerAt: chat.lastAnswerAt, unread: chat.unread,
      }));
    } catch (e) { /* без хранилища — лента живёт до F5 */ }
  }

  function chatClearStore() {
    try { sessionStorage.removeItem(CHAT_STORE_KEY); } catch (e) { /* нечего стирать */ }
  }

  // Смена пользователя (первый вход после загрузки, вход другим человеком):
  // текущая попытка устаревает, лента — только своя из sessionStorage.
  function chatSwitchUser(user) {
    chatSeq++;
    chatPosting = false;
    chatPollingJob = null;
    chatModelTitle = null;
    chatModelRequested = false;
    chat = chatEmptyState(user);
    var saved = null;
    try { saved = JSON.parse(sessionStorage.getItem(CHAT_STORE_KEY) || 'null'); } catch (e) { saved = null; }
    if (!saved || saved.user !== user || !Array.isArray(saved.messages)) {
      chatClearStore();
      return;
    }
    if (typeof saved.conversationId === 'string' && saved.conversationId) chat.conversationId = saved.conversationId;
    chat.messages = saved.messages.slice(-CHAT_MAX_MESSAGES);
    chat.pending = saved.pending && typeof saved.pending.startedAt === 'number' ? saved.pending : null;
    chat.lastAnswerAt = typeof saved.lastAnswerAt === 'number' ? saved.lastAnswerAt : 0;
    chat.unread = saved.unread === true;
  }

  // Из refreshAiStatus: каждый заход на «Отчёты» (стартовый экран).
  function chatSetAvailable(available) {
    var user = currentUser ? currentUser.email : null;
    if (chat.user !== user) chatSwitchUser(user);
    chatAvailable = !!available && !!user && !viewAsUser;
    if (chatAvailable) {
      chatEnsureRoot();
      chatResume();
    }
    chatRender();
  }

  // renderLogin: кнопки нет, ленту не трогаем — после повторного входа тем же
  // человеком (истекла сессия) она на месте.
  function chatHide() {
    chatAvailable = false;
    chat.open = false;
    chatRender();
  }

  // «Выйти» и удаление аккаунта: ленту стираем, ждать нечего.
  function chatForget() {
    chatSeq++;
    chatPosting = false;
    chatPollingJob = null;
    chat = chatEmptyState(null);
    chatClearStore();
    chatHide();
  }

  function chatEnsureRoot() {
    if (chatRoot) return;
    chatRoot = document.createElement('div');
    chatRoot.id = 'chat-root';
    chatRoot.hidden = true;
    chatRoot.innerHTML =
      '<button type="button" class="chat-fab" id="chat-fab" aria-label="Спросить ИИ" title="Спросить ИИ">' +
      '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" ' +
      'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path d="M21 12a8 8 0 0 1-11.6 7.1L4 20.5l1.4-4.9A8 8 0 1 1 21 12z"/>' +
      '<path d="M9 10h6M9 13.5h4"/></svg>' +
      '<span class="chat-fab-dot" id="chat-fab-dot" hidden></span></button>' +
      '<section class="chat-panel" id="chat-panel" role="dialog" aria-labelledby="chat-title" hidden>' +
      '<header class="chat-head">' +
      '<div class="chat-head-text"><h2 id="chat-title">Спросить</h2>' +
      '<div class="chat-model" id="chat-model" hidden></div></div>' +
      '<button type="button" class="chat-head-btn" id="chat-new">Новый диалог</button>' +
      '<button type="button" class="chat-head-btn chat-collapse" id="chat-collapse" aria-label="Свернуть" title="Свернуть">' +
      '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" ' +
      'stroke-linecap="round" aria-hidden="true"><path d="M5 12h14"/></svg></button>' +
      '</header>' +
      '<div class="chat-log" id="chat-log" aria-live="polite"></div>' +
      '<form class="chat-form" id="chat-form" novalidate>' +
      '<textarea id="chat-input" rows="2" placeholder="Ваш вопрос…" aria-label="Ваш вопрос"></textarea>' +
      '<button type="submit" class="btn chat-send" id="chat-send">Спросить</button>' +
      '<p class="chat-input-err" id="chat-input-err" hidden></p>' +
      '</form>' +
      '</section>';
    document.body.appendChild(chatRoot);

    document.getElementById('chat-fab').addEventListener('click', chatOpen);
    document.getElementById('chat-collapse').addEventListener('click', chatCollapse);
    document.getElementById('chat-new').addEventListener('click', chatNewDialog);
    document.getElementById('chat-panel').addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        chatCollapse();
      }
    });
    document.getElementById('chat-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      chatSend();
    });
    var input = document.getElementById('chat-input');
    input.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter' && !ev.shiftKey && !ev.isComposing) {
        ev.preventDefault();
        chatSend();
      }
    });
    input.addEventListener('input', function () {
      if (chatUtf8Bytes(input.value.trim()) <= CHAT_TEXT_MAX_BYTES) chatShowInputError('');
    });
  }

  function chatShowInputError(text) {
    var el = document.getElementById('chat-input-err');
    if (!el) return;
    el.textContent = text;
    el.hidden = !text;
  }

  function chatMessageHtml(m) {
    var text = escapeHtml(m.text || '');
    if (m.role === 'user') return '<div class="chat-msg chat-msg-user">' + text + '</div>';
    if (m.role === 'error') return '<div class="chat-msg chat-msg-err">' + text + '</div>';
    if (m.role === 'divider') return '<div class="chat-divider">' + text + '</div>';
    var sign = m.provider ? CHAT_PROVIDER_TITLE[m.provider] || m.provider : '';
    return '<div class="chat-msg chat-msg-ai">' + text +
      (sign ? '<div class="chat-sign">— ' + escapeHtml(sign) + '</div>' : '') + '</div>';
  }

  // Поле ввода не перерисовывается: фокус, курсор и набранный текст живут сами.
  function chatRender() {
    if (!chatRoot) return;
    chatRoot.hidden = !chatAvailable;
    var open = chatAvailable && chat.open;
    // chat-available — для отступа липких панелей экранов под кнопку (D8).
    document.body.classList.toggle('chat-available', chatAvailable);
    document.body.classList.toggle('chat-open', open);
    document.getElementById('chat-fab').hidden = open;
    document.getElementById('chat-fab-dot').hidden = !chat.unread;
    document.getElementById('chat-panel').hidden = !open;

    var model = document.getElementById('chat-model');
    model.hidden = !chatModelTitle;
    model.innerHTML = chatModelTitle
      ? 'Модель: ' + escapeHtml(chatModelTitle) + '<span class="chat-model-hint">Сменить — /ai в Telegram-боте</span>'
      : '';

    document.getElementById('chat-send').disabled = !!chat.pending || chatPosting;

    if (!open) return;
    var log = document.getElementById('chat-log');
    var html = chat.messages.map(chatMessageHtml).join('');
    if (chat.pending) {
      html += '<div class="chat-msg chat-msg-ai chat-pending' + (chatLive.text ? ' chat-live' : '') + '">' +
        escapeHtml(chatPendingText()) + '</div>';
    }
    if (!html) html = '<p class="chat-hint">' + escapeHtml(CHAT_HINT) + '</p>';
    log.innerHTML = html;
    log.scrollTop = log.scrollHeight;
  }

  function chatOpen() {
    if (!chatAvailable) return;
    chat.open = true;
    chat.unread = false;
    chatSave();
    chatRender();
    chatLoadModel();
    document.getElementById('chat-input').focus();
  }

  function chatCollapse() {
    chat.open = false;
    chatRender();
    var fab = document.getElementById('chat-fab');
    if (fab && chatAvailable) fab.focus();
  }

  // Один раз за загрузку страницы (и за пользователя): провайдер меняется в
  // боте командой /ai, на вебе его не выбирают (D6).
  function chatLoadModel() {
    if (chatModelRequested) return;
    chatModelRequested = true;
    var seq = chatSeq;
    apiFetch('/api/ai/settings', { credentials: 'include' })
      .then(function (res) { return res.ok ? res.json() : null; })
      .then(function (data) {
        if (seq !== chatSeq || !data || typeof data.provider !== 'string') return;
        var p = (Array.isArray(data.providers) ? data.providers : []).filter(function (x) {
          return x && x.id === data.provider;
        })[0];
        chatModelTitle = p && p.title ? String(p.title) : CHAT_PROVIDER_TITLE[data.provider] || data.provider;
        chatRender();
      }, function () { /* строки «Модель» просто нет */ });
  }

  function chatNewDialog() {
    if (chat.pending && chat.pending.jobId) aiDeleteJob(chat.pending.jobId);
    var user = chat.user;
    chatSeq++;
    chatPosting = false;
    chatPollingJob = null;
    chat = chatEmptyState(user);
    chat.open = true;
    chatSave();
    chatShowInputError('');
    chatRender();
    document.getElementById('chat-input').focus();
  }

  function chatSend() {
    var input = document.getElementById('chat-input');
    var text = input.value.trim();
    if (!chatAvailable || !text || chat.pending || chatPosting) return;
    if (chatUtf8Bytes(text) > CHAT_TEXT_MAX_BYTES) {
      chatShowInputError(CHAT_TEXT.tooLong);
      return;
    }
    chatShowInputError('');

    // wallet-ai забывает диалог через 30 минут — не делаем вид, что помнит
    // (требование «Устаревший диалог»).
    if (chat.lastAnswerAt && Date.now() - chat.lastAnswerAt > CHAT_STALE_MS && chat.messages.length) {
      chat.conversationId = chatNewConversationId();
      chat.messages.push({ role: 'divider', text: CHAT_TEXT.stale });
    }
    chat.messages.push({ role: 'user', text: text });
    input.value = '';

    var seq = chatSeq;
    var key = 'web-chat:' + uuidV4();
    chat.pending = { jobId: null, startedAt: Date.now(), key: key };
    chatLive = { text: '', tool: false, dots: 2 };
    chatPosting = true;
    chatSave();
    chatRender();

    var now = new Date();
    apiFetch('/api/ai/jobs', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        kind: 'chat',
        idempotency_key: key,
        input: {
          text: text,
          conversation_id: chat.conversationId,
          now: { date: isoDate(now), time: localTime(now) },
        },
      }),
    })
      .then(function (res) {
        if (res.status === 401) {
          chatPosting = false;
          if (seq === chatSeq) renderLogin();
          return null;
        }
        return res.json().catch(function () { return {}; }).then(function (data) {
          if (res.status === 202 && data && data.job_id) return data;
          var err = new Error(data && data.error ? data.error : 'HTTP ' + res.status);
          err.status = res.status;
          err.code = data && data.error;
          throw err;
        });
      })
      .then(function (data) {
        if (!data) return;
        chatPosting = false;
        if (seq !== chatSeq) {
          aiDeleteJob(data.job_id); // «Новый диалог», пока задание создавалось
          return;
        }
        chat.pending.jobId = data.job_id;
        chatSave();
        chatRender();
        chatStream(seq, data.job_id);
      })
      .catch(function (err) {
        chatPosting = false;
        if (seq !== chatSeq) return;
        var t = CHAT_TEXT.generic;
        if (!err.status) t = CHAT_TEXT.network;
        else if (err.status === 503) t = err.code === 'provider_unavailable' ? CHAT_TEXT.providerUnavailable : CHAT_TEXT.off;
        else if (err.status === 429) t = CHAT_TEXT.busy;
        chatFinish(seq, { role: 'error', text: t });
      });
  }

  // Long-poll ?wait=25 (до 30 с таймаута гейтвея). Предел 150 с считается от
  // отправки (pending.startedAt лежит в sessionStorage — действует и после F5).
  function chatPoll(seq, jobId) {
    if (seq !== chatSeq || !chat.pending) return;
    if (Date.now() - chat.pending.startedAt > CHAT_WAIT_LIMIT_MS) {
      aiDeleteJob(jobId);
      chatFinish(seq, { role: 'error', text: CHAT_TEXT.timeout });
      return;
    }
    chatPollingJob = jobId;
    apiFetch('/api/ai/jobs/' + encodeURIComponent(jobId) + '?wait=25', { credentials: 'include' })
      .then(function (res) {
        if (seq !== chatSeq) return null;
        if (res.status === 401) {
          chatPollingJob = null; // задание ждёт: после входа и F5 опрос продолжится
          renderLogin();
          return null;
        }
        if (!res.ok) {
          var err = new Error('HTTP ' + res.status);
          err.status = res.status;
          throw err;
        }
        return res.json();
      })
      .then(function (job) {
        if (!job || seq !== chatSeq) return;
        if (job.status === 'queued' || job.status === 'running') {
          chatPoll(seq, jobId);
          return;
        }
        if (job.status === 'done' && job.result && typeof job.result.text === 'string') {
          if (typeof job.result.conversation_id === 'string' && job.result.conversation_id) {
            chat.conversationId = job.result.conversation_id;
          }
          chatFinish(seq, { role: 'ai', text: job.result.text, provider: job.result.provider || '' });
          return;
        }
        var t = CHAT_TEXT.generic;
        if (job.status === 'failed') {
          if (job.failure === 'tools_unavailable' || job.failure === 'auth_expired') t = CHAT_TEXT.noData;
          else if (job.failure === 'provider_refused') t = CHAT_TEXT.refused;
        }
        chatFinish(seq, { role: 'error', text: t });
      })
      .catch(function (err) {
        if (seq !== chatSeq) return;
        chatFinish(seq, { role: 'error', text: err.status ? CHAT_TEXT.generic : CHAT_TEXT.network });
      });
  }

  // --- Ответ по мере генерации (openspec chat-live-reply) ---

  // Что в «пузыре» ожидания: накопленный текст ответа, а пока его нет —
  // «Думаю» (после вызова инструмента «Смотрю данные») с бегущими точками.
  function chatPendingText() {
    if (chatLive.text) return chatLive.text;
    return (chatLive.tool ? 'Смотрю данные' : 'Думаю') + CHAT_DOTS[chatLive.dots % 3];
  }

  // Меняет только «пузырь»: событий десятки в секунду, перерисовывать ленту целиком нельзя.
  function chatPaintPending() {
    var el = chatRoot ? chatRoot.querySelector('.chat-pending') : null;
    if (!el) return;
    el.textContent = chatPendingText();
    el.classList.toggle('chat-live', !!chatLive.text);
    var log = document.getElementById('chat-log');
    if (log && log.scrollHeight - log.scrollTop - log.clientHeight < 80) log.scrollTop = log.scrollHeight; // пользователь не листал вверх
  }

  function chatStartDots() {
    if (chatDotsTimer) return;
    chatDotsTimer = setInterval(function () {
      if (!chat.pending) {
        clearInterval(chatDotsTimer);
        chatDotsTimer = null;
        return;
      }
      if (chatLive.text) return;
      chatLive.dots += 1;
      chatPaintPending();
    }, 700);
  }

  // Один кадр SSE: id/event/data. null — не событие хода (комментарий, мусор).
  function sseParseFrame(frame) {
    var ev = { id: 0, type: '', data: null };
    var data = '';
    frame.split('\n').forEach(function (line) {
      if (!line || line.charAt(0) === ':') return;
      var i = line.indexOf(':');
      var field = i < 0 ? line : line.slice(0, i);
      var value = i < 0 ? '' : line.slice(i + 1).replace(/^ /, '');
      if (field === 'id') ev.id = parseInt(value, 10) || 0;
      else if (field === 'event') ev.type = value;
      else if (field === 'data') data += (data ? '\n' : '') + value;
    });
    if (!ev.type) return null;
    try { ev.data = data ? JSON.parse(data) : {}; } catch (e) { ev.data = {}; }
    return ev;
  }

  function sseSupported() {
    return typeof ReadableStream !== 'undefined' && typeof TextDecoder !== 'undefined';
  }

  // Чтение text/event-stream из res.body — общее для чата и «Справки».
  // onEvent(ev) вызывается на каждый кадр, false — дальше не читать; alive()
  // проверяется на каждом куске. Промис: true — поток закрыл сервер, false —
  // остановились сами; обрыв связи — отказ промиса.
  function sseRead(body, onEvent, alive) {
    var reader = body.getReader();
    var decoder = new TextDecoder();
    var buf = '';
    function stop() {
      reader.cancel().catch(function () { /* соединения уже нет */ });
      return false;
    }
    function pump() {
      return reader.read().then(function (r) {
        if (!alive()) return stop();
        if (r.done) return true;
        buf += decoder.decode(r.value, { stream: true }).replace(/\r/g, '');
        var cut;
        while ((cut = buf.indexOf('\n\n')) >= 0) {
          var ev = sseParseFrame(buf.slice(0, cut));
          buf = buf.slice(cut + 2);
          if (ev && onEvent(ev) === false) return stop();
        }
        return pump();
      });
    }
    return pump();
  }

  // Поток событий задания (fetch + ReadableStream, не EventSource: нужны
  // заголовки Accept и Last-Event-ID). Итог всегда берёт chatPoll — он же
  // разбирает сбои, подпись и предел ожидания; поток только показывает черновик.
  function chatStream(seq, jobId) {
    if (seq !== chatSeq || !chat.pending) return;
    chatPollingJob = jobId;
    chatStartDots();
    if (!sseSupported()) {
      chatPoll(seq, jobId);
      return;
    }
    var lastId = 0;
    var emptyCloses = 0;
    var fellBack = false;

    function fallback() {
      if (fellBack) return;
      fellBack = true;
      chatPoll(seq, jobId);
    }

    function open() {
      if (fellBack || seq !== chatSeq || !chat.pending) return;
      if (Date.now() - chat.pending.startedAt > CHAT_WAIT_LIMIT_MS) { fallback(); return; } // предел — в chatPoll
      var headers = { Accept: 'text/event-stream' };
      if (lastId > 0) headers['Last-Event-ID'] = String(lastId);
      apiFetch('/api/ai/jobs/' + encodeURIComponent(jobId) + '/events', { credentials: 'include', headers: headers })
        .then(function (res) {
          if (fellBack || seq !== chatSeq) return;
          if (res.status === 401) {
            chatPollingJob = null; // как у long-poll: после входа и F5 ожидание продолжится
            renderLogin();
            return;
          }
          var type = res.headers.get('Content-Type') || '';
          if (!res.ok || !res.body || type.indexOf('text/event-stream') !== 0) { fallback(); return; } // потока нет (404, 429)
          return read(res.body);
        })
        .catch(fallback);
    }

    function read(body) {
      var progressed = false;
      function current() { return !fellBack && seq === chatSeq && !!chat.pending; }
      return sseRead(body, function (ev) {
        if (ev.id > lastId) lastId = ev.id;
        progressed = true;
        if (ev.type === 'delta' && ev.data && typeof ev.data.text === 'string') {
          chatLive.text += ev.data.text;
          chatPaintPending();
        } else if (ev.type === 'tool') {
          chatLive.text = ''; // текст перед инструментом — не ответ
          chatLive.tool = true;
          chatPaintPending();
        } else if (ev.type === 'done' || ev.type === 'error') {
          fallback(); // итог — из задания
          return false;
        }
      }, current).then(function (closed) {
        if (!closed || !current()) return;
        // гейтвей закрыл поток (30 с молчания) или обрыв
        emptyCloses = progressed ? 0 : emptyCloses + 1;
        if (emptyCloses >= CHAT_STREAM_MAX_RECONNECTS) fallback();
        else open();
      }).catch(fallback);
    }

    open();
  }

  function chatFinish(seq, message) {
    if (seq !== chatSeq) return;
    chat.pending = null;
    chatPollingJob = null;
    chat.messages.push(message);
    chat.lastAnswerAt = Date.now();
    if (!chat.open) chat.unread = true;
    chatSave();
    chatRender();
  }

  // После F5 или повторного входа: задание из sessionStorage дождаться.
  // Без job_id (страницу перезагрузили, пока POST был в пути) ждать нечего.
  function chatResume() {
    if (!chat.pending || chatPosting) return;
    if (!chat.pending.jobId) {
      chatFinish(chatSeq, { role: 'error', text: CHAT_TEXT.generic });
      return;
    }
    if (chatPollingJob !== chat.pending.jobId) {
      chatLive = { text: '', tool: false, dots: 2 };
      chatStream(chatSeq, chat.pending.jobId);
    }
  }

  function boot() {
    app.innerHTML = '<p class="sub">Загрузка…</p>';
    viewAsUser = null; // свежая загрузка страницы — режим просмотра прошлой сессии не переживает F5
    // См. PENDING_INVITE_TOKEN_KEY выше — откладываем ДО запроса /auth/me
    // (не после), потому что дальше по коду может последовать полный уход
    // на google.com: если пользователь ещё не залогинен, ниже покажем
    // renderJoinLogin(), а не renderLogin().
    var joinToken = parseJoinPath(location.pathname);
    if (joinToken) setPendingInviteToken(joinToken);

    apiFetch('/auth/me', { credentials: 'include' })
      .then(function (res) {
        if (res.status === 401) {
          if (joinToken) renderJoinLogin();
          else renderLogin();
          return;
        }
        if (!res.ok) throw new Error('HTTP ' + res.status);
        // Отчёты — стартовый экран (было renderDashboard — демо-CRUD
        // кошельков; см. чат про то, что дизайн предполагает пользователя,
        // который после авторизации попадает сразу в кабинет отчётов, а не
        // в служебную демо-форму). currentUser выставляется здесь же —
        // renderReports() и renderAdmin() читают её как модульную
        // переменную, не параметром.
        return res.json().then(function (user) {
          currentUser = user;
          // Приглашение — раньше остального: если оно есть, "Отчёты" должны
          // открыться УЖЕ в присоединённом леджере, а не в старом (если он
          // был) с ошибкой где-то в стороне.
          return acceptPendingInviteIfAny().then(function () {
            // Зашли по /join/<token>, уже будучи залогинены (сессия ещё не
            // истекла — обычного Google-редиректа тогда вообще не было) —
            // адресная строка не должна продолжать показывать одноразовую
            // ссылку после того, как она использована.
            if (joinToken) history.replaceState(null, '', '/');

            // hash с предыдущей загрузки (F5) — восстанавливаем именно тот
            // экран/фильтр "Отчётов", что были до перезагрузки, а не всегда
            // стартовый "Обзор" за дефолтный период. isApplyingHistoryState —
            // чтобы switchReportsView('over') внутри самой renderReports() не
            // запушил лишнюю промежуточную запись раньше restored-состояния.
            // renderReports() сама зовёт refreshPeriod() под дефолтный фильтр
            // в конце; applyReportsHistoryState() ниже зовёт его ещё раз под
            // восстановленный — двойной запрос ТОЛЬКО в этом (нечастом) случае
            // F5 с непустым hash, сознательно не устранён ради того, чтобы не
            // заводить отдельный "renderReports(skipInitialLoad)" ради одного
            // редкого пути.
            var restored = parseReportsHash(location.hash);
            isApplyingHistoryState = true;
            cmpModeFromUrl = restored ? restored.cmpMode : null;
            renderReports();
            cmpModeFromUrl = null;
            isApplyingHistoryState = false;
            if (restored) applyReportsHistoryState(restored);
            // Одна запись истории, отражающая РЕАЛЬНО показанный экран — см.
            // replaceReportsUrlState.
            replaceReportsUrlState(reportsView);
          });
        });
      })
      .catch(function (err) {
        renderError('Не удалось связаться с сервером: ' + err.message);
      });
  }

  initVersionBadge();
  wirePillPickers();
  boot();
})();
