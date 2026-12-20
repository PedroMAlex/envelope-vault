# Docs de domínio

Como as skills de engenharia devem consumir a documentação de domínio deste repositório ao explorar o código.

## Antes de explorar, leia

- **`GLOSSARY.md`** na raiz.
- **`docs/adr/`**: leia as ADRs que tocam a área em que você vai trabalhar.

Se algum desses arquivos não existir, **siga em silêncio**. Não aponte a ausência nem sugira criá-los de antemão. A skill `/domain-modeling` (alcançada por `/grill-with-docs` e `/improve-codebase-architecture`) os cria sob demanda, quando termos ou decisões são de fato resolvidos.

## Estrutura de arquivos

Contexto único:

```
/
├── GLOSSARY.md
├── docs/adr/
│   ├── 0001-envelope-encryption-com-tink.md
│   └── 0002-armazenamento-e-rotacao-da-chave-mestra.md
└── src/
```

## Use o vocabulário do glossário

Quando a sua saída nomear um conceito de domínio (num título de issue, numa proposta de refatoração, numa hipótese, num nome de teste), use o termo como definido em `GLOSSARY.md`. Não derive para sinônimos que o glossário evita explicitamente.

Se o conceito de que você precisa ainda não está no glossário, isso é um sinal: ou você está inventando uma linguagem que o projeto não usa (reconsidere), ou há uma lacuna real (anote-a para o `/domain-modeling`).

## Aponte conflitos com ADRs

Se a sua saída contradiz uma ADR existente, mostre isso explicitamente em vez de sobrescrever em silêncio:

> _Contradiz a ADR-0002 (armazenamento da chave mestra), mas vale reabrir porque…_
