# Issue tracker: GitHub

Os issues e as specs deste repositório vivem como issues do GitHub. Use o CLI `gh` em todas as operações.

## Convenções

- **Criar um issue**: `gh issue create --title "..." --body "..."`. Use heredoc para corpos com várias linhas.
- **Ler um issue**: `gh issue view <number> --json number,title,body,labels,comments`.
- **Listar issues**: `gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'`, com os filtros `--label` e `--state` adequados.
- **Tornar um issue sub-issue de um pai**: `gh issue create --parent <parent> ...`, ou `gh issue edit <parent> --add-sub-issue <child>` depois (`gh` 2.94+). Com `gh` mais antigo: `gh api --method POST repos/<owner>/<repo>/issues/<parent>/sub_issues -F sub_issue_id=<child-db-id>` (id de banco, como em **Bloqueio** abaixo). Sem sub-issues, ponha `Parte de #<parent>` no topo do corpo do filho.
- **Comentar num issue**: `gh issue comment <number> --body "..."`
- **Aplicar / remover labels**: `gh issue edit <number> --add-label "..."` / `--remove-label "..."`
- **Fechar**: `gh issue close <number> --comment "..."`

O repositório é inferido de `git remote -v`; o `gh` faz isso sozinho quando roda dentro de um clone.

## Pull requests como superfície de triagem

**PRs como superfície de pedidos: não.** _(Mude para `sim` se este repositório tratar PRs externos como pedidos de funcionalidade; o `/triage` lê esta flag.)_

Com `sim`, os PRs passam pelas mesmas labels e estados dos issues, com os equivalentes `gh pr`:

- **Ler um PR**: `gh pr view <number> --comments` e `gh pr diff <number>` para o diff.
- **Listar PRs externos para triagem**: `gh api --paginate 'repos/{owner}/{repo}/pulls?state=open' --jq '.[] | select(.author_association | IN("OWNER","MEMBER","COLLABORATOR") | not) | {number, title, author: .user.login, author_association, labels: [.labels[].name]}'`.
- **Comentar / rotular / fechar**: `gh pr comment`, `gh pr edit --add-label`/`--remove-label`, `gh pr close`.

O GitHub usa um único espaço de números para issues e PRs, então um `#42` solto pode ser qualquer um dos dois: resolva com `gh pr view 42` e, se falhar, `gh issue view 42`.

## Quando uma skill diz "publicar no issue tracker"

Crie um issue no GitHub.

## Quando uma skill diz "buscar o ticket relevante"

Leia-o como em **Ler um issue** acima.

## Operações de wayfinding

Usadas pelo `/wayfinder`. O **mapa** é um único issue, com issues **filhos** como tickets.

- **Mapa**: um único issue com a label `wayfinder:map`, contendo o corpo Notes / Decisions-so-far / Fog. `gh issue create --label wayfinder:map`.
- **Ticket filho**: um issue ligado ao mapa como sub-issue do GitHub (ver **Tornar um issue sub-issue de um pai**). Onde sub-issues não estão habilitados, acrescente o filho a uma task list no corpo do mapa e ponha `Parte de #<map>` no topo do corpo do filho. Labels: `wayfinder:<type>` (`research`/`prototype`/`grilling`/`task`). Depois de reivindicado, o ticket é atribuído a quem o conduz.
- **Bloqueio**: as **dependências nativas de issue** do GitHub, a representação canônica e visível na interface. Acrescente uma aresta com `gh api --method POST repos/<owner>/<repo>/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`, onde `<blocker-db-id>` é o **id de banco** numérico do bloqueador (`gh api repos/<owner>/<repo>/issues/<n> --jq .id`, _não_ o `#number` nem o `node_id`). O GitHub informa `issue_dependencies_summary.blocked_by` (só bloqueadores abertos, a trava viva). Onde dependências não estão disponíveis, use uma linha `Bloqueado por: #<n>, #<n>` no topo do corpo do filho. Um ticket está desbloqueado quando todos os bloqueadores estão fechados.
- **Consulta da fronteira**: liste os filhos abertos do mapa (`gh issue list --state open`, restrito aos sub-issues / task list do mapa), descarte os que têm bloqueador aberto (`issue_dependencies_summary.blocked_by > 0`, ou um issue aberto na linha `Bloqueado por`) ou responsável; o primeiro na ordem do mapa vence.
- **Reivindicar**: `gh issue edit <n> --add-assignee @me`, a primeira escrita da sessão.
- **Resolver**: `gh issue comment <n> --body "<answer>"`, depois `gh issue close <n>`, depois acrescente um ponteiro de contexto (resumo + link) ao Decisions-so-far do mapa.

## Convenções específicas deste repositório

- **Idioma**: títulos e corpos de issue e de PR em português (ver `AGENTS.md`).
- **Milestones**: um por semana do roadmap (`Semana 1` … `Semana 5`). Todo issue pertence a exatamente um: `gh issue create --milestone "Semana 1" ...`.
- **Tamanho**: um issue vira um pull request. Se um issue não couber num PR de menos de ~400 linhas alteradas, divida-o.
- **Issues de segurança** citam no corpo a ameaça (`T1`–`T9` em `docs/threat-model.md`) ou a ADR que implementam.
- **Fechamento**: o corpo do PR diz `Closes #<n>`; o merge na `develop` fecha o issue. Nunca feche à mão um issue que um PR resolve.
- **Público**: issues e PRs são lidos por quem nunca falou com o mantenedor. Escreva o contexto, não só a tarefa.

## Quadro do projeto

O andamento é acompanhado no GitHub Project [envelope-vault — roadmap](https://github.com/users/PedroMAlex/projects/2), público e vinculado a este repositório (projeto número `2` do usuário `PedroMAlex`).

Colunas do campo **Status**, em ordem:

| Status         | Quando o card está aqui                               |
| -------------- | ----------------------------------------------------- |
| `Backlog`      | Registrado, ainda sem detalhe suficiente para começar |
| `Pronto`       | Especificado e desbloqueado; pode ser pego            |
| `Em andamento` | Alguém está implementando                             |
| `Em revisão`   | PR aberto, aguardando revisão                         |
| `Concluído`    | Merge feito na `develop`                              |

- **Todo issue novo entra no quadro**: `gh project item-add 2 --owner PedroMAlex --url <issue-url>`, com Status `Backlog` ou `Pronto`.
- **Ao começar um issue**, mova o card para `Em andamento`; **ao abrir o PR**, para `Em revisão`. Mover: `gh project item-edit --id <item-id> --project-id <project-id> --field-id <status-field-id> --single-select-option-id <option-id>`; os ids saem de `gh project field-list 2 --owner PedroMAlex --format json` e `gh project item-list 2 --owner PedroMAlex --format json`.
- **`Concluído` é automático**: as automações do GitHub movem o card quando o issue fecha ou o PR é mergeado. Não mova para lá à mão.
