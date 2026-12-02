import js from '@eslint/js';
import tseslint from 'typescript-eslint';
import prettierConfig from 'eslint-config-prettier';

export default tseslint.config(
    {
        ignores: [
            'node_modules/**',
            'dist/**',
            'logs/**',
            'dumps/**',
            'allure-results/**',
            'allure-report/**',
            'test-results/**',
            'playwright-report/**',
            '.agents/.kit-incoming/**',
        ],
    },
    js.configs.recommended,
    ...tseslint.configs.recommended,
    prettierConfig,
    {
        files: ['**/*.ts'],
        rules: {
            '@typescript-eslint/no-explicit-any': 'error',
            '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
            'no-restricted-imports': [
                'error',
                {
                    patterns: [
                        {
                            group: ['../../*', '../../../*', '../../../../*'],
                            message: 'Deep relative imports (../../) are forbidden. Use TypeScript path aliases (@shared/*, @tests/*, @config/*).',
                        },
                    ],
                },
            ],
        },
    }
);
