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

browserApi?.runtime.onInstalled.addListener(() => {
  void (async () => {
    try {
      await hardenVolatileSessionStorage();
      const settings = await loadUserSettings();
      await syncDnrTrackerBlocking(settings.enableDnrTrackerBlocking);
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
      await syncDnrTrackerBlocking(settings.enableDnrTrackerBlocking);
    } catch (error) {
      safeLogger.warn('service-worker', 'Error during onStartup initialization', error);
    }
  })();
});
