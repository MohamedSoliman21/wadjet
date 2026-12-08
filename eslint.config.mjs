import js from '@eslint/js';
import tseslint from 'typescript-eslint';
import reactHooks from 'eslint-plugin-react-hooks';

export default [
  {
    ignores: [
      'dist/**',
      'dist-firefox/**',
      'dist-safari/**',
      'node_modules/**',
      'coverage/**',
      'playwright-report/**',
      'test-results/**',
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['src/**/*.{ts,tsx}', 'tests/**/*.{ts,tsx}', 'e2e/**/*.{ts,tsx}'],
    plugins: {
      'react-hooks': reactHooks,
    },
    rules: {
      ...reactHooks.configs.recommended.rules,
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_' },
      ],
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-script-url': 'error',
      'no-restricted-properties': [
        'error',
        {
          property: 'innerHTML',
          message: 'Never assign innerHTML in extension code; use DOM APIs and textContent.',
        },
        {
          property: 'outerHTML',
          message: 'Never assign outerHTML in extension code; use DOM APIs and textContent.',
        },
        {
          property: 'insertAdjacentHTML',
          message: 'Never call insertAdjacentHTML in extension code; use DOM APIs and textContent.',
        },
      ],
      'no-restricted-syntax': [
        'error',
        {
          selector: 'JSXAttribute[name.name="dangerouslySetInnerHTML"]',
          message: 'Never use dangerouslySetInnerHTML in extension UI components.',
        },
      ],
    },
  },
  {
    files: ['src/**/*.{ts,tsx}'],
    rules: {
      '@typescript-eslint/no-non-null-assertion': 'error',
    },
  },
  {
    files: ['src/content/**/*.{ts,tsx}'],
    rules: {
      'no-restricted-properties': [
        'error',
        {
          property: 'innerHTML',
          message: 'Never assign innerHTML in extension code; use DOM APIs and textContent.',
        },
        {
          property: 'outerHTML',
          message: 'Never assign outerHTML in extension code; use DOM APIs and textContent.',
        },
        {
          property: 'insertAdjacentHTML',
          message: 'Never call insertAdjacentHTML in extension code; use DOM APIs and textContent.',
        },
        {
          property: 'value',
          message: 'Privacy invariant: content scripts must NEVER read form control .value.',
        },
        {
          property: 'defaultValue',
          message: 'Privacy invariant: content scripts must NEVER read form control .defaultValue.',
        },
        {
          property: 'files',
          message: 'Privacy invariant: content scripts must NEVER read file input .files.',
        },
      ],
      'no-restricted-globals': [
        'error',
        {
          name: 'FormData',
          message: 'Privacy invariant: content scripts must NEVER construct FormData.',
        },
      ],
    },
  },
  {
    files: ['tests/**/*.{ts,tsx}', 'e2e/**/*.{ts,tsx}'],
    rules: {
      // Test fixtures legitimately construct DOM via innerHTML in jsdom and test malicious script URLs
      'no-restricted-properties': 'off',
      'no-script-url': 'off',
    },
  }
];
