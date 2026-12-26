import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import id from './locales/id';
import en from './locales/en';

const saved = localStorage.getItem('fcp_locale');

void i18n.use(initReactI18next).init({
  resources: {
    id: { translation: id },
    en: { translation: en },
  },
  lng: saved ?? 'id',
  fallbackLng: 'en',
  interpolation: { escapeValue: false },
});

export function setLocale(locale: string) {
  localStorage.setItem('fcp_locale', locale);
  void i18n.changeLanguage(locale);
}

export default i18n;