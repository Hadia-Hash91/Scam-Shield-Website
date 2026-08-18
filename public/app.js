window.api = async function (path, options) {
  const opts = Object.assign({ headers: {} }, options || {});
  if (opts.body && !(opts.body instanceof FormData)) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(opts.body);
  }
  let res;
  try {
    res = await fetch(path, opts);
  } catch (e) {
    const msg = window.I18n ? I18n.t('err_no_server') : 'Cannot reach the server. Run "npm start" and open http://localhost:3000';
    const err = new Error(msg);
    err.status = 0;
    throw err;
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || 'Request failed');
    err.status = res.status;
    throw err;
  }
  return data;
};

window.setUser = function (user) {
  localStorage.setItem('scamshield_user', JSON.stringify(user));
  window.dispatchEvent(new CustomEvent('auth:changed'));
};

window.getUser = function () {
  try {
    return JSON.parse(localStorage.getItem('scamshield_user'));
  } catch (e) {
    return null;
  }
};

window.logout = function () {
  localStorage.removeItem('scamshield_user');
  window.dispatchEvent(new CustomEvent('auth:changed'));
};

window.requireAuth = function () {
  var user = getUser();
  if (!user) {
    window.location.replace('login.html');
    return null;
  }
  return user;
};

function bindLangToggle() {
  document.querySelectorAll('.lang-toggle').forEach(function (btn) {
    btn.addEventListener('click', function () {
      I18n.setLang(I18n.lang === 'en' ? 'ur' : 'en');
    });
  });
}

function initialsOf(name) {
  if (!name) return '?';
  var parts = String(name).trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return '?';
  var first = parts[0].charAt(0).toUpperCase();
  var last = parts.length > 1 ? parts[parts.length - 1].charAt(0).toUpperCase() : '';
  return first + last;
}

function applyAuthUI() {
  var user = getUser();
  var name = user && (user.fullName || user.email);
  document.querySelectorAll('[data-user-name]').forEach(function (el) {
    el.textContent = name || el.getAttribute('data-user-name') || '';
  });
  document.querySelectorAll('[data-user-initials]').forEach(function (el) {
    el.textContent = initialsOf(name);
  });
  document.querySelectorAll('[data-user-link]').forEach(function (el) {
    el.setAttribute('href', user ? 'profile.html' : 'login.html');
    el.classList.remove('hidden');
  });
  document.querySelectorAll('[data-auth-hidden]').forEach(function (el) {
    el.classList.toggle('hidden', !user);
  });
  document.querySelectorAll('[data-anon-hidden]').forEach(function (el) {
    el.classList.toggle('hidden', !!user);
  });
  document.dispatchEvent(new CustomEvent('auth:applied'));
}

window.initAuthUI = applyAuthUI;

document.addEventListener('DOMContentLoaded', function () {
  bindLangToggle();
  applyAuthUI();
  window.dispatchEvent(new CustomEvent('scamapp:ready'));
});

document.addEventListener('i18n:changed', function () {
  applyAuthUI();
});
