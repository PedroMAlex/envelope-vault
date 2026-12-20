# Modelo de ameaças

Status: rascunho v1 — revisado ao fim de cada semana do roadmap.

## 1. O que protegemos (ativos)

| Ativo | Por que importa |
|---|---|
| Valores de segredo (senhas, API keys, tokens) | É a razão de existir do cofre. Vazar um compromete outro sistema. |
| Chave mestra (KEK) | Decifra todas as data keys, portanto todos os segredos. O ativo de maior valor. |
| Data keys (DEKs) | Uma por segredo. Vazar uma DEK em claro expõe um segredo. |
| Credenciais de cliente (API keys) | Quem tem uma pode agir como aquele cliente. |
| Log de auditoria | Evidência de quem acessou o quê. Inútil se puder ser editado em silêncio. |

## 2. De quem protegemos (atores)

- **Atacante externo** com acesso de rede à API, sem credenciais.
- **Atacante com um dump do banco** (vazamento de backup, SQL injection em outro ponto, snapshot mal configurado).
- **Cliente legítimo que extrapola** — um cliente que tenta ler segredos fora das suas permissões.
- **Insider com acesso ao banco** que tenta ler segredos ou apagar rastros do log de auditoria.

## 3. Fronteiras de confiança

```
[client app] --HTTPS + API key--> [vault API] --SQL--> [PostgreSQL]
                                       |
                                       +--reads at startup--> [master key source]
```

- O banco **não é confiável** para texto em claro: ele só guarda ciphertext e hashes.
- A chave mestra vive **fora do banco**, numa fonte separada (ver ADR-0002).
- A memória do processo do cofre é confiável (ver fora de escopo).

## 4. Ameaças e mitigações

| # | Ameaça | Mitigação |
|---|---|---|
| T1 | Um dump do banco vaza segredos | Segredos cifrados com DEKs por segredo; DEKs embrulhadas pela KEK, que nunca é guardada no banco. Um dump contém só ciphertext. |
| T2 | O atacante troca ciphertexts entre linhas (ex.: move um segredo cifrado para um registro que ele consegue ler) | AEAD com **associated data** = id do segredo + versão. A decifração falha se um ciphertext for movido para outro registro. |
| T3 | A chave mestra é comprometida | KEKs versionadas e rotação (ADR-0002): a nova KEK vira a primária, todas as DEKs são re-embrulhadas, a KEK antiga é destruída. |
| T4 | Um cliente lê segredos que não deveria | Toda requisição autenticada por API key; políticas restringem cada cliente a prefixos de caminho (ex.: `payments/*`). Negar por padrão. |
| T5 | API keys vazam do banco | API keys guardadas só como hashes SHA-256 (as chaves são valores aleatórios de alta entropia, então um hash simples basta). Mostradas em claro uma única vez, na criação. |
| T6 | Um insider edita ou apaga entradas da auditoria | Tabela de auditoria só de inserção com uma **hash chain**: cada entrada guarda o hash da anterior. Um endpoint de verificação detecta qualquer quebra na cadeia. |
| T7 | Segredos vazam por logs, erros ou métricas | Valores de segredo e material de chave nunca vão para log; um tipo de valor dedicado se mascara no `toString()`. Testado. |
| T8 | Bugs de criptografia caseira | Nenhuma primitiva própria. Só Google Tink (ADR-0001). |
| T9 | Força bruta / enumeração na API | Rate limiting por cliente; erro idêntico para "não encontrado" e "proibido". |

## 5. Fora de escopo (declarado explicitamente)

- Um atacante com root no host que roda o cofre (pode ler a memória do processo, inclusive a KEK).
- Um operador malicioso com acesso à fonte da chave mestra.
- Ataques de canal lateral (tempo, cache) além do que o Tink já trata.
- Hardware security modules (HSM) e KMS de nuvem — o desenho deixa uma porta para eles (ADR-0002), mas não são implementados.
- Alta disponibilidade e replicação multirregião.

## 6. Questões em aberto

- Os segredos devem manter as versões antigas depois de uma atualização? (Tendência: sim, com limite de retenção.)
- Por quanto tempo a KEK antiga é mantida depois que uma rotação começa? (Até o re-embrulho terminar + um período de carência.)
