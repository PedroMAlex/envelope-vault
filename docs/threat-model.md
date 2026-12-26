# Modelo de ameaças

Status: rascunho v3 (26/12/2026) — revisado ao fim de cada semana do roadmap. O histórico de mudanças está no fim do documento.

## 1. O que protegemos (ativos)

| Ativo | Por que importa |
|---|---|
| Valores de segredo (senhas, API keys, tokens) | É a razão de existir do cofre. Vazar um compromete outro sistema. |
| Chave mestra (KEK) | Decifra todas as data keys, portanto todos os segredos. O ativo de maior valor. |
| Data keys (DEKs) | Uma por versão de segredo. Vazar uma DEK em claro expõe um único valor. |
| Credenciais de cliente (API keys) | Quem tem uma pode agir como aquele cliente. |
| Log de auditoria | Evidência de quem acessou o quê. Inútil se puder ser editado em silêncio. |
| Chave da auditoria (HMAC) | Quem a tem consegue forjar a cadeia de auditoria. Fica fora do banco e separada da KEK. |
| Sessão do console | Quem a usa age como o admin dono dela até expirar. Vale menos que a API key, porque expira e não sai do navegador em texto legível por script (ADR-0005). |

## 2. De quem protegemos (atores)

- **Atacante externo** com acesso de rede à API, sem credenciais.
- **Atacante com um dump do banco** (vazamento de backup, SQL injection em outro ponto, snapshot mal configurado).
- **Cliente legítimo que extrapola** — um cliente que tenta ler segredos fora das suas permissões.
- **Insider com acesso ao banco** que tenta ler segredos ou apagar rastros do log de auditoria.
- **Atacante na web** que leva o admin a abrir uma página maliciosa enquanto está logado no console, ou que
  consegue injetar script no console (XSS, dependência de npm comprometida).

## 3. Fronteiras de confiança

```
[client app]    --HTTPS + API key-------> [TLS proxy] --HTTP (rede interna)--> [vault API] --SQL--> [PostgreSQL]
[admin browser] --HTTPS + session cookie->                                          |
                                                                                    +--serves--> [admin console (static SPA)]
                                                                                    +--reads at startup--> [master keyset file]
                                                                                    +--reads at startup--> [audit keyset file]
                                                                                    +--writes checkpoints--> [log pipeline]
```

- O banco **não é confiável** para texto em claro: ele só guarda ciphertext e hashes.
- A chave mestra vive **fora do banco**, numa fonte separada (ver ADR-0002).
- A chave da auditoria vive **fora do banco** e num keyset separado do da KEK.
- O **TLS termina no proxy** da plataforma de hospedagem. A porta HTTP do cofre só escuta na rede interna e **nunca é pública**.
- O **pipeline de logs** está fora do alcance de quem controla o banco: é onde a âncora da auditoria é publicada (T6).
- O **navegador do admin não guarda credenciais reutilizáveis**: a API key é trocada uma vez por uma sessão
  num cookie `HttpOnly`, e o console é servido pelo próprio cofre, na mesma origem (ADR-0005).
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
| T10 | Um script injetado no console (XSS) rouba credenciais ou age como o admin | A API key nunca chega ao navegador: ela é trocada uma vez por uma sessão num cookie `HttpOnly`, que o JavaScript não lê. CSP estrita, sem script nem estilo inline, só da própria origem. React escapa a saída por padrão, e o lint proíbe `dangerouslySetInnerHTML` e `eval`. O console da v1 não mostra valores de segredo. Um XSS ainda pode agir com a sessão enquanto a página está aberta: isso é reduzido, não eliminado. |
| T11 | Outro site faz o navegador do admin agir no console (CSRF, clickjacking) | Cookie `SameSite=Strict`. Toda requisição que muda estado com sessão exige o cabeçalho `X-CSRF-Token`, que nasce com a sessão e que o SPA guarda só na memória: depois de recarregar a página, ele o busca de novo em `GET /v1/session`, cuja resposta outra origem não consegue ler. O `Origin` também é conferido. O console nunca abre num frame (`frame-ancestors 'none'`). |
| T12 | Uma sessão do console é sequestrada ou esquecida aberta | Identificador opaco de 256 bits, guardado no servidor só como hash. Expira após 15 minutos sem uso e após 8 horas de qualquer jeito. Logout encerra a sessão no servidor, e revogar a API key encerra todas as sessões dela na requisição seguinte. Todo login cria uma sessão nova. Respostas da API com `Cache-Control: no-store`. Abrir e encerrar sessão entram na auditoria. |
| T13 | Uma dependência do front-end é comprometida (cadeia de suprimentos do npm) | Componentes do shadcn/ui e do ReUI copiados para o repositório como código revisável, nada carregado de CDN em tempo de execução. Lockfile e versões fixas, build no CI, Dependabot, e cada dependência nova aprovada por um humano. A CSP limita para onde um script comprometido consegue mandar dados. |
| T9 | Força bruta / enumeração na API | Antes da autenticação, as falhas são limitadas **por IP**, porque ainda não existe um cliente identificado; depois dela, as requisições são limitadas por cliente. A defesa principal contra adivinhar chaves é a entropia (256 bits). Erro idêntico para "não encontrado" e "proibido", com a política avaliada antes de consultar o banco. |

## 5. Fora de escopo (declarado explicitamente)

- Um atacante com root no host que roda o cofre (pode ler a memória do processo, inclusive a KEK).
- Um operador malicioso com acesso à fonte da chave mestra.
- Quem tem, ao mesmo tempo, o banco e o keyset da auditoria, ou o banco e o pipeline de logs: pode reescrever a cadeia ou a sua âncora. O T6 protege contra quem tem só o banco.
- Ataques de canal lateral (tempo, cache) além do que o Tink já trata.
- Hardware security modules (HSM) e KMS de nuvem — o desenho deixa uma porta para eles (ADR-0002), mas não são implementados.
- Alta disponibilidade e replicação multirregião.
- Um navegador do admin já comprometido (extensão maliciosa, malware na máquina): ele lê a página e age como o
  admin, com ou sem as mitigações do T10.

## 6. Questões resolvidas

- **Os segredos mantêm as versões antigas depois de uma atualização?** Sim. Cada atualização cria uma versão imutável com DEK própria, e ficam as 5 últimas.
- **Por quanto tempo a KEK antiga é mantida depois de uma rotação?** Até nenhuma linha referenciá-la, quando é desabilitada; ela é destruída 7 dias depois, para permitir restaurar um backup recente.

Não há questões em aberto nesta versão.

## Histórico

| Versão | Data | Mudança |
|---|---|---|
| v1 | 12/2026 | Primeira versão. |
| v3 | 26/12/2026 | Console web de admin (ADR-0005): sessão do console como ativo, atacante na web, navegador na fronteira e ameaças T10 a T13. Navegador comprometido declarado fora de escopo. |
| v2 | 20/12/2026 | Decisões do [questionamento da Fase 2](notas/questionamento-fase-2.md): T3 separa rotação de incidente (Q1); T6 com HMAC e âncora no log (Q2, Q3); T9 com limite por IP antes da autenticação (Q12); DEK por versão e AAD com UUID (Q8, Q9); questões abertas fechadas (Q8, Q16); TLS no proxy (Q19); Actuator restrito no T7 (Q17); limite do T6 declarado fora de escopo. |
