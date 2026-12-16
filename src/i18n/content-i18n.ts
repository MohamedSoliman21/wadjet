import type { SupportedLocale } from '@/i18n/types';

type SubmitWarnKey =
  'badge' | 'titleHttp' | 'titleMutated' | 'titleExternal' | 'proceed' | 'cancel';

const CONTENT_STRINGS: Record<SupportedLocale, Record<SubmitWarnKey, string>> = {
  en: {
    badge: 'Wadjet Pre-Submission Warning',
    titleHttp: 'Unencrypted Sensitive Form Submission Paused',
    titleMutated: 'Form Destination Changed After Page Load',
    titleExternal: 'Sensitive Form Submits to an External Domain',
    proceed: 'Submit Anyway',
    cancel: 'Cancel Submission (Recommended)',
  },
  ar: {
    badge: 'تحذير وادجيت قبل الإرسال',
    titleHttp: 'تم إيقاف إرسال نموذج حساس غير مشفّر',
    titleMutated: 'تغيّرت وجهة النموذج بعد تحميل الصفحة',
    titleExternal: 'يرسل النموذج الحساس البيانات إلى نطاق خارجي',
    proceed: 'إرسال على أي حال',
    cancel: 'إلغاء الإرسال (موصى به)',
  },
  es: {
    badge: 'Advertencia previa de Wadjet',
    titleHttp: 'Envío de formulario sensible sin cifrar pausado',
    titleMutated: 'El destino del formulario cambió tras cargar la página',
    titleExternal: 'El formulario sensible envía datos a un dominio externo',
    proceed: 'Enviar de todos modos',
    cancel: 'Cancelar envío (Recomendado)',
  },
  fr: {
    badge: 'Avertissement Wadjet avant envoi',
    titleHttp: 'Envoi non chiffré d’un formulaire sensible suspendu',
    titleMutated: 'La destination du formulaire a changé après le chargement',
    titleExternal: 'Ce formulaire sensible envoie des données vers un domaine externe',
    proceed: 'Envoyer quand même',
    cancel: 'Annuler l’envoi (Recommandé)',
  },
  de: {
    badge: 'Wadjet-Warnung vor dem Senden',
    titleHttp: 'Unverschlüsselte Übermittlung eines sensiblen Formulars pausiert',
    titleMutated: 'Formularziel wurde nach dem Laden der Seite geändert',
    titleExternal: 'Sensibles Formular sendet Daten an eine externe Domain',
    proceed: 'Trotzdem senden',
    cancel: 'Senden abbrechen (Empfohlen)',
  },
  zh: {
    badge: 'Wadjet 提交前警告',
    titleHttp: '已暂停未加密的敏感表单提交',
    titleMutated: '页面加载后表单提交目标已更改',
    titleExternal: '敏感表单正向外部域名提交数据',
    proceed: '仍然提交',
    cancel: '取消提交（推荐）',
  },
  ja: {
    badge: 'Wadjet 送信前警告',
    titleHttp: '暗号化されていない機密フォームの送信を一時停止しました',
    titleMutated: 'ページ読み込み後にフォームの送信先が変更されました',
    titleExternal: '機密フォームが外部ドメインへ送信しようとしています',
    proceed: 'このまま送信',
    cancel: '送信をキャンセル（推奨）',
  },
  ko: {
    badge: 'Wadjet 제출 전 경고',
    titleHttp: '암호화되지 않은 민감한 양식 제출이 일시 중지되었습니다',
    titleMutated: '페이지 로드 후 양식 제출 대상이 변경되었습니다',
    titleExternal: '민감한 양식이 외부 도메인으로 데이터를 제출합니다',
    proceed: '그래도 제출',
    cancel: '제출 취소 (권장)',
  },
  hi: {
    badge: 'Wadjet सबमिट से पहले चेतावनी',
    titleHttp: 'असुरक्षित संवेदनशील फ़ॉर्म सबमिशन रोका गया',
    titleMutated: 'पेज लोड होने के बाद फ़ॉर्म का गंतव्य बदल गया',
    titleExternal: 'संवेदनशील फ़ॉर्म बाहरी डोमेन पर डेटा भेज रहा है',
    proceed: 'फिर भी सबमिट करें',
    cancel: 'सबमिट रद्द करें (अनुशंसित)',
  },
};

function detectContentLocale(): SupportedLocale {
  const raw = typeof navigator !== 'undefined' ? navigator.language : 'en';
  const base = (raw || 'en').trim().toLowerCase().split(/[-_]/)[0];
  if (
    base === 'ar' ||
    base === 'es' ||
    base === 'fr' ||
    base === 'de' ||
    base === 'zh' ||
    base === 'ja' ||
    base === 'ko' ||
    base === 'hi'
  ) {
    return base;
  }
  return 'en';
}

export function tContent(key: SubmitWarnKey): string {
  const locale = detectContentLocale();
  return CONTENT_STRINGS[locale][key] ?? CONTENT_STRINGS.en[key];
}
