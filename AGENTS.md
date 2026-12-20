# AGENTS.md — regras para agentes de IA neste repositório

Você escreve o código; um humano revisa e aprova cada mudança.
Leia `docs/threat-model.md` e todos os arquivos de `docs/adr/` antes da primeira mudança.

## Idioma

- **Código em inglês**: identificadores, pacotes, classes, métodos, comentários, javadoc,
  mensagens de log e de erro, nomes de tabela e coluna, rotas e campos JSON.
- **Todo o resto em português**: README, ADRs, threat model, PRD, `docs/`, issues,
  pull requests, descrições de label e mensagens de commit.
- O prefixo do Conventional Commits continua o padrão (`feat:`, `fix:`, `docs:`…);
  a descrição depois dele é em português.

## Fluxo de trabalho

- Trabalhe numa branch e abra um **pull request**. Nunca faça push na `main`.
- Um assunto por PR. Prefira PRs com menos de ~400 linhas alteradas.
- A descrição do PR deve trazer: **o que** mudou, **por quê**, **como foi testado**
  e **qual ADR ou ameaça** (T1–T9) ele toca, se houver.
- Se uma tarefa for ambígua ou conflitar com uma ADR, pare e pergunte no PR em vez de adivinhar.

## Arquitetura (ADR-0003)

- `domain` não importa nada fora da JDK. Nenhuma anotação ou tipo de Spring, JPA ou Tink.
- `application` depende só de `domain`.
- Adapters nunca dependem uns dos outros.
- Só `adapters.out.crypto` e `adapters.out.keys` podem usar o Tink.
- Os testes ArchUnit são a fonte da verdade. Se reprovarem, corrija o código, não o teste.

## Criptografia (ADR-0001, ADR-0002)

- Use **apenas o Google Tink**. Nunca chame primitivas de `javax.crypto` diretamente, nunca
  escolha IVs, nonces, modos ou padding à mão.
- Sempre passe associated data (`secretId:version`) ao cifrar e ao decifrar.
- Nunca registre em log, imprima, serialize em JSON nem inclua em exceções: valores de segredo,
  data keys, o keyset mestre ou API keys. Use o tipo de valor mascarado.
- Nunca commite material de chave. Os testes geram chaves novas em tempo de execução.

## Testes

- Todo caso de uso tem testes unitários na camada domain/application, sem Spring.
- Mudanças de persistência e de API têm testes de integração com **Testcontainers** (PostgreSQL).
- Comportamento relevante para a segurança precisa de um teste que prove também o caso de falha
  (ex.: decifrar com associated data errada deve falhar; um cliente fora do seu prefixo de
  caminho deve receber o mesmo erro que "não encontrado").
- O CI precisa estar verde antes de pedir revisão.

## Exige aprovação humana explícita — não faça por conta própria

- Alterar ou apagar regras ArchUnit, ADRs ou o threat model.
- Adicionar uma dependência nova (explique no PR o porquê e o que foi considerado).
- Mudar qualquer coisa no armazenamento de chaves, na rotação de chaves ou na hash chain da auditoria.
- Desabilitar, pular ou enfraquecer qualquer teste.

## Estilo

- Java 21+, Spring Boot estável mais recente, Gradle ou Maven conforme definido na semana 1.
- Classes pequenas, nomes explícitos, nada de one-liners espertos em código de segurança.
- Comentários explicam o *porquê*, não o *quê*.

## Branches

- `main` guarda só releases. Ela muda por um pull request de release vindo da `develop`, revisado por um humano.
- `develop` é a branch de integração e a padrão. Toda branch de trabalho nasce da `develop`
  e volta para ela por pull request.
- Nomes de branch: `feat/<slug>`, `fix/<slug>`, `docs/<slug>`, `chore/<slug>`, `test/<slug>`.
- Mensagens de commit seguem o Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`, `refactor:`).
- Agentes nunca fazem merge. Quem faz o merge é o revisor humano.

## Agent skills

### Issue tracker

Os issues ficam no GitHub Issues deste repositório, com um milestone por semana do roadmap. Ver `docs/agents/issue-tracker.md`.

### Triage labels

Quatro labels de tipo (`bug`, `enhancement`, `docs`, `security`) mais os papéis de triagem, com `needs-review` no lugar de `needs-triage`. Ver `docs/agents/triage-labels.md`.

### Domain docs

Contexto único: `GLOSSARY.md` e `docs/adr/` na raiz. Ver `docs/agents/domain.md`.
