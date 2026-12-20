# ADR-0003: Clean Architecture verificada pelo ArchUnit

- Status: aceita
- Data: 2026-12

## Contexto

A maior parte do código será escrita por agentes de IA, via pull requests. Agentes são rápidos,
mas tendem a pegar atalhos entre camadas (um controller chamando um repository, o
domínio importando Spring). Revisão de código sozinha não pega toda violação.
As regras de arquitetura precisam ser **executáveis**, para que o build reprove antes da revisão.

## Decisão

Pacotes, sob `io.github.pedromalex.vault`:

```
domain/          entidades, value objects, serviços de domínio, portas (interfaces)
application/     casos de uso; depende só de domain
adapters/
  in/web/        controllers REST, DTOs de requisição/resposta
  out/persistence/  entidades JPA e repositories
  out/crypto/    implementações Tink das portas de criptografia
  out/keys/      implementações de MasterKeyProvider
config/          ligação do Spring
```

Regras, verificadas por testes ArchUnit que rodam no CI:

1. `domain` não depende de **nada** fora da JDK: nada de Spring, JPA ou Tink.
2. `application` depende só de `domain`.
3. `adapters` podem depender de `application` e `domain`; nunca o contrário.
4. Adapters não dependem uns dos outros (`in.web` nunca toca `out.persistence`).
5. Nenhum ciclo entre pacotes.
6. Só `adapters.out.crypto` e `adapters.out.keys` podem importar `com.google.crypto.tink`.

## Consequências

- ✅ Violações reprovam o build, sejam escritas por uma pessoa ou por um agente.
- ✅ O domínio continua testável com testes unitários simples, sem contexto Spring.
- ✅ Trocar o Tink, o banco ou a fonte de chaves toca um único adapter.
- ⚠️ Mais código de mapeamento entre camadas (DTO ↔ domínio ↔ entidade JPA). Aceito.
- ⚠️ As próprias regras ArchUnit podem ser enfraquecidas por um agente. Regra: mudanças nos
  testes de arquitetura exigem aprovação humana explícita (ver `AGENTS.md`).

## Alternativas consideradas

- **Camadas só por tipo técnico (controller/service/repository)** — rejeitada:
  deixa o domínio vazar para a persistência e para o código de framework.
- **Módulos Java (JPMS) ou módulos Maven separados** — isolamento mais forte, mas configuração mais
  pesada; pode ser revisitado se o projeto crescer.
