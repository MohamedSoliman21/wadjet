import { beforeEach } from 'vitest';
import { clearThreatIntelCache } from '@/integrations/api-guard';

beforeEach(() => {
  clearThreatIntelCache();
});
