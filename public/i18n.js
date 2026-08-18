window.I18n = {
  lang: localStorage.getItem('scamshield_lang') || 'en',
  strings: {},

  async init() {
    await this.load();
    this.apply();
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', () => this.apply());
    }
  },

  async load() {
    try {
      const res = await fetch('/locales/' + this.lang + '.json');
      this.strings = await res.json();
    } catch (e) {
      this.strings = {};
    }
  },

  t(key) {
    return this.strings[key] != null ? this.strings[key] : key;
  },

  async setLang(lang) {
    this.lang = lang;
    localStorage.setItem('scamshield_lang', lang);
    await this.load();
    this.apply();
  },

  apply() {
    const isUr = this.lang === 'ur';
    document.documentElement.setAttribute('lang', this.lang);
    document.documentElement.setAttribute('dir', isUr ? 'rtl' : 'ltr');
    if (document.body) {
      document.body.style.fontFamily = isUr ? "'Noto Sans Arabic', sans-serif" : '';
    }
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      el.textContent = this.t(el.getAttribute('data-i18n'));
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
      el.setAttribute('placeholder', this.t(el.getAttribute('data-i18n-placeholder')));
    });
    document.querySelectorAll('[data-i18n-lang]').forEach((el) => {
      el.textContent = isUr ? 'English' : 'اردو';
    });
    document.dispatchEvent(new CustomEvent('i18n:changed'));
  }
};

I18n.init();
