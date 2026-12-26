// Lint of the console. The security rules (T10, ADR-0005 decision 5) are checked by lint-self-test.mjs,
// so switching one of them off fails the build.
import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["node_modules/"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["**/*.{ts,tsx}"],
    languageOptions: {
      parserOptions: { ecmaFeatures: { jsx: true } },
      // no-implied-eval only recognises the timers when it knows they are the browser's globals.
      globals: { window: "readonly", self: "readonly", setTimeout: "readonly", setInterval: "readonly" },
    },
    rules: {
      // Code built from strings runs whatever reached the string; the CSP also forbids it.
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      // React escapes everything it renders, except HTML handed over through this prop.
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message: "dangerouslySetInnerHTML bypasses React's escaping (threat T10).",
        },
        {
          // The same prop handed over as an object: createElement(…, { dangerouslySetInnerHTML }) or a JSX spread.
          selector: "Property[key.name='dangerouslySetInnerHTML']",
          message: "dangerouslySetInnerHTML bypasses React's escaping (threat T10).",
        },
      ],
    },
  },
  {
    // Build scripts run in Node, not in the browser.
    files: ["**/*.mjs"],
    languageOptions: {
      globals: { console: "readonly", process: "readonly" },
    },
  },
);
