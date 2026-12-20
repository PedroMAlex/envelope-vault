# Labels de triagem

Este repositório mantém um conjunto pequeno de labels, em dois grupos. Os nomes das labels ficam
em inglês porque as skills de engenharia os leem como identificadores; as descrições são em português.

## Labels de tipo

Que tipo de trabalho um issue é. Todo issue recebe exatamente uma.

| Label         | Significado                                                        |
| ------------- | ------------------------------------------------------------------ |
| `bug`         | Algo se comporta diferente do que dizem os docs ou os testes       |
| `enhancement` | Capacidade nova ou melhoria                                        |
| `docs`        | Só documentação                                                    |
| `security`    | Implementa ou afeta uma mitigação de `docs/threat-model.md`        |

## Papéis de triagem

As skills de engenharia falam em cinco papéis canônicos de triagem. Esta tabela os mapeia para as labels usadas aqui.

| Label em mattpocock/skills | Label neste tracker | Significado                                   |
| -------------------------- | ------------------- | --------------------------------------------- |
| `needs-triage`             | `needs-review`      | O mantenedor precisa avaliar este issue       |
| `needs-info`               | `needs-info`        | Aguardando mais detalhes de quem abriu        |
| `ready-for-agent`          | `ready-for-agent`   | Totalmente especificado, pronto para um agente |
| `ready-for-human`          | `ready-for-human`   | Exige implementação ou decisão humana         |
| `wontfix`                  | `wontfix`           | Não será feito                                |

Quando uma skill menciona um papel (ex.: "aplique a label de pronto para agente"), use a label correspondente desta tabela.
