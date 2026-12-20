# Modelo de ameaças

Status: rascunho v2 (20/12/2026) — revisado ao fim de cada semana do roadmap. O histórico de mudanças está no fim do documento.

## 1. O que protegemos (ativos)

| Ativo | Por que importa |
|---|---|
| Valores de segredo (senhas, API keys, tokens) | É a razão de existir do cofre. Vazar um compromete outro sistema. |
| Chave mestra (KEK) | Decifra todas as data keys, portanto todos os segredos. O ativo de maior valor. |
| Data keys (DEKs) | Uma por versão de segredo. Vazar uma DEK em claro expõe um único valor. |
| Credenciais de cliente (API keys) | Quem tem uma pode agir como aquele cliente. |
| Log de auditoria | Evidência de quem acessou o quê. Inútil se puder ser editado em silêncio. |
| Chave da auditoria (HMAC) | Quem a tem consegue forjar a cadeia de auditoria. Fica fora do banco e separada da KEK. |

## 2. De quem protegemos (atores)

- **Atacante externo** com acesso de rede à API, sem credenciais.
- **Atacante com um dump do banco** (vazamento de backup, SQL injection em outro ponto, snapshot mal configurado).
- **Cliente legítimo que extrapola** — um cliente que tenta ler segredos fora das suas permissões.
- **Insider com acesso ao banco** que tenta ler segredos ou apagar rastros do log de auditoria.

## 3. Fronteiras de confiança

```
[client app] --HTTPS + API key--> [TLS proxy] --HTTP (rede interna)--> [vault API] --SQL--> [PostgreSQL]
                                                                          |
                                                                          +--reads at startup--> [master keyset file]
                                                                          +--reads at startup--> [audit keyset file]
                                                                          +--writes checkpoints--> [log pipeline]
```

- O banco **não é confiável** para texto em claro: ele só guarda ciphertext e hashes.
- A chave mestra vive **fora do banco**, numa fonte separada (ver ADR-0002).
- A chave da auditoria vive **fora do banco** e num keyset separado do da KEK.
- O **TLS termina no proxy** da plataforma de hospedagem. A porta HTTP do cofre só escuta na rede interna e **nunca é pública**.
- O **pipeline de logs** está fora do alcance de quem controla o banco: é onde a âncora da auditoria é publicada (T6).
- A memória do processo do cofre é confiável (ver fora de escopo).

## 4. Ameaças e mitigações

| # | Ameaça | Mitigação |
|---|---|---|
| T1 | Um dump do banco vaza segredos | Segredos cifrados com uma DEK por versão de segredo; DEKs embrulhadas pela KEK, que nunca é guardada no banco. Um dump contém só ciphertext. |
| T2 | O atacante troca ciphertexts entre linhas (ex.: move um segredo cifrado para um registro que ele consegue ler) | AEAD com **associated data** = UUID interno do segredo + versão (não o caminho, que pode mudar). A decifração falha se um ciphertext for movido para outro registro. |
| T3 | A chave mestra é comprometida | Duas operações distintas (ADR-0002). **Rotação de rotina**: a nova KEK vira a primária, as DEKs são re-embrulhadas, e a KEK antiga é desabilitada quando nenhuma linha a referencia e destruída 7 dias depois. Protege contra quem roubar a KEK no futuro. **Resposta a incidente**: quando a KEK pode ter vazado, re-embrulhar não basta, porque quem tem a KEK antiga e um dump já tem as DEKs em claro. Cada versão ganha DEK nova e é recifrada, e os donos dos segredos afetados são avisados para trocar os valores na origem. |
| T4 | Um cliente lê segredos que não deveria | Toda requisição autenticada por API key; políticas restringem cada cliente a prefixos de caminho (ex.: `payments/*`). Negar por padrão. |
| T5 | API keys vazam do banco | API keys guardadas só como hashes SHA-256 (as chaves são valores aleatórios de alta entropia, então um hash simples basta). Mostradas em claro uma única vez, na criação. |
| T6 | Um insider edita ou apaga entradas da auditoria | Tabela de auditoria só de inserção, encadeada por **HMAC**: cada entrada guarda o MAC da anterior, calculado com uma chave que não está no banco, então quem só tem o banco não consegue recalcular a cadeia. O topo da cadeia é **ancorado** periodicamente no log da aplicação, fora do alcance do banco, o que detecta também o corte das últimas entradas. Um endpoint verifica a cadeia contra um checkpoint tirado do log. Gravações concorrentes são serializadas, e uma operação cuja entrada não grava é negada. |
| T7 | Segredos vazam por logs, erros ou métricas | Valores de segredo e material de chave nunca vão para log; um tipo de valor dedicado se mascara no `toString()`. Do Actuator, só `health` fica exposto: `heapdump` e `env` entregariam a memória e a configuração do processo. Respostas de erro são genéricas. Testado. |
| T8 | Bugs de criptografia caseira | Nenhuma primitiva própria. Só Google Tink (ADR-0001). |
| T9 | Força bruta / enumeração na API | Antes da autenticação, as falhas são limitadas **por IP**, porque ainda não existe um cliente identificado; depois dela, as requisições são limitadas por cliente. A defesa principal contra adivinhar chaves é a entropia (256 bits). Erro idêntico para "não encontrado" e "proibido", com a política avaliada antes de consultar o banco. |

## 5. Fora de escopo (declarado explicitamente)

- Um atacante com root no host que roda o cofre (pode ler a memória do processo, inclusive a KEK).
- Um operador malicioso com acesso à fonte da chave mestra.
- Quem tem, ao mesmo tempo, o banco e o keyset da auditoria, ou o banco e o pipeline de logs: pode reescrever a cadeia ou a sua âncora. O T6 protege contra quem tem só o banco.
- Ataques de canal lateral (tempo, cache) além do que o Tink já trata.
- Hardware security modules (HSM) e KMS de nuvem — o desenho deixa uma porta para eles (ADR-0002), mas não são implementados.
- Alta disponibilidade e replicação multirregião.

## 6. Questões resolvidas

- **Os segredos mantêm as versões antigas depois de uma atualização?** Sim. Cada atualização cria uma versão imutável com DEK própria, e ficam as 5 últimas.
- **Por quanto tempo a KEK antiga é mantida depois de uma rotação?** Até nenhuma linha referenciá-la, quando é desabilitada; ela é destruída 7 dias depois, para permitir restaurar um backup recente.

Não há questões em aberto nesta versão.

## Histórico

| Versão | Data | Mudança |
|---|---|---|
| v1 | 12/2026 | Primeira versão. |
| v2 | 20/12/2026 | Decisões do [questionamento da Fase 2](notas/questionamento-fase-2.md): T3 separa rotação de incidente (Q1); T6 com HMAC e âncora no log (Q2, Q3); T9 com limite por IP antes da autenticação (Q12); DEK por versão e AAD com UUID (Q8, Q9); questões abertas fechadas (Q8, Q16); TLS no proxy (Q19); Actuator restrito no T7 (Q17); limite do T6 declarado fora de escopo. |
