import { beforeAll } from 'vitest';
import { changeLanguage } from '../i18n';

// Existing assertions and CA compatibility tests remain Vietnamese; English coverage is explicit.
beforeAll(async () => {
  await changeLanguage('vi');
});
