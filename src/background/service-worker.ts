import { syncLocaleFromSetting } from '@/i18n';
import { registerMessageHandler } from '@/background/message-handler';
import {
  registerNavigationListeners,
  syncDnrTrackerBlocking,
} from '@/background/navigation-monitor';
import { getBrowserApi } from '@/shared/browser-api';
import { safeLogger } from '@/shared/logger';
import { hardenVolatileSessionStorage, loadUserSettings } from '@/shared/storage';

// Initialize all MV3 event listeners synchronously at top level
registerNavigationListeners();
registerMessageHandler();
void hardenVolatileSessionStorage();

const browserApi = getBrowserApi();

browserApi?.runtime.onInstalled.addListener((details) => {
  void (async () => {
    try {
      await hardenVolatileSessionStorage();
      const settings = await loadUserSettings();
      syncLocaleFromSetting(settings.language);
      await syncDnrTrackerBlocking(settings.enableDnrTrackerBlocking);
      if (details?.reason === 'install' && !settings.onboardingCompleted && browserApi?.tabs) {
        const onboardingUrl = browserApi.runtime.getURL('onboarding.html');
        await browserApi.tabs.create({ url: onboardingUrl });
      }
      safeLogger.info('service-worker', 'Wadjet initialized');
    } catch (error) {
      safeLogger.warn('service-worker', 'Error during onInstalled initialization', error);
    }
  })();
});

browserApi?.runtime.onStartup.addListener(() => {
  void (async () => {
    try {
      await hardenVolatileSessionStorage();
      const settings = await loadUserSettings();
      syncLocaleFromSetting(settings.language);
      await syncDnrTrackerBlocking(settings.enableDnrTrackerBlocking);
    } catch (error) {
      safeLogger.warn('service-worker', 'Error during onStartup initialization', error);
    }
  })();
});
