// Proves that the lint really refuses the constructs threat T10 forbids. Without this, a change to
// eslint.config.js could switch a rule off and "npm run lint" would keep passing on clean code.
import { ESLint } from "eslint";

const forbidden = [
  {
    name: "dangerouslySetInnerHTML",
    code: 'export const Page = (props: { html: string }) => <div dangerouslySetInnerHTML={{ __html: props.html }} />;\n',
  },
  {
    name: "dangerouslySetInnerHTML through createElement",
    code: 'import { createElement } from "react";\nexport const page = (html: string) => createElement("div", { dangerouslySetInnerHTML: { __html: html } });\n',
  },
  {
    name: "dangerouslySetInnerHTML through a JSX spread",
    code: 'export const Page = (props: { html: string }) => <div {...{ dangerouslySetInnerHTML: { __html: props.html } }} />;\n',
  },
  { name: "eval", code: 'export const run = (source: string) => eval(source);\n' },
  { name: "new Function", code: 'export const compile = (source: string) => new Function(source);\n' },
  { name: "string passed to setTimeout", code: 'setTimeout("alert(1)", 10);\n' },
];

const eslint = new ESLint();
let failures = 0;

for (const example of forbidden) {
  const [result] = await eslint.lintText(example.code, { filePath: "src/LintSelfTest.tsx" });
  const errors = result.messages.filter((message) => message.severity === 2);
  if (errors.length === 0) {
    console.error(`lint self-test: ${example.name} was accepted, but the lint must refuse it`);
    failures++;
  } else {
    console.log(`lint self-test: ${example.name} refused (${errors.map((e) => e.ruleId).join(", ")})`);
  }
}

if (failures > 0) {
  process.exit(1);
}
