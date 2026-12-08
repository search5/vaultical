import { initReactI18next } from "react-i18next";
import i18n from "i18next";
import Backend from "i18next-http-backend";

const resolveInitialLanguage = () => {
  if (typeof window === "undefined") return "en";
  const stored = window.localStorage.getItem("lang");
  if (stored) return stored;
  const browserLang = (window.navigator.language || "").toLowerCase();
  return browserLang.startsWith("ko") ? "ko" : "en";
};

i18n
  .use(Backend)
  .use(initReactI18next)
  .init({
    lng: resolveInitialLanguage(),
    fallbackLng: "en",
    supportedLngs: ["en", "ko", "fr", "pt-BR", "es", "tr"],
    debug: process.env.NODE_ENV === "development",
    ns: ["translations"],
    backend: {
      loadPath: `/locales/{{lng}}/{{ns}}.json?v=${INFISICAL_LOCALES_HASH}`
    },
    interpolation: {
      escapeValue: false
    }
  });
