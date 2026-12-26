# ADR-0005: Console web servido pelo cofre, com sessão no servidor (BFF)

- Status: proposta
- Data: 2026-12-26

## Contexto

Até a v1.0.0, o cofre só tinha uma API HTTP com JSON. Quem o administra usa `curl`, copia IDs e API keys
entre comandos, lê JSON cru e procura checkpoints da auditoria no log com `grep`. Isso funciona para quem
escreveu o guia, mas não para um produto que outras pessoas vão operar. O objetivo agora é um console web
para o admin, com a experiência de um produto, sem enfraquecer nenhuma mitigação do modelo de ameaças.

Um navegador muda o que precisa ser protegido:

- **A credencial.** Hoje tudo se autentica por API key `evk_…`, que vale até ser revogada. Uma API key
  guardada no navegador (`localStorage`, `sessionStorage`, memória do JavaScript) fica ao alcance de
  qualquer script que rode na página. Um único XSS a entrega, e ela continua valendo depois que o ataque
  termina.
- **Requisições forjadas.** Com credencial em cookie, outra página pode tentar fazer o navegador do admin
  chamar o cofre (CSRF) ou embutir o console num frame (clickjacking).
- **O código do front-end.** Um SPA traz dependências de npm que rodam com os mesmos poderes da página.

O protótipo aprovado (console de admin: painel, clientes e políticas, chave mestra, auditoria) usa a
linguagem visual do shadcn/ui e do ReUI.

## Decisão

1. **Um SPA servido pelo próprio cofre, na mesma origem.**
   - React + TypeScript + Vite, em `frontend/` na raiz do repositório.
   - Componentes do **shadcn/ui** e do **ReUI**, copiados para o repositório como código-fonte (é o modelo
     de distribuição dos dois), e não carregados de um CDN.
   - O build do Maven compila o front-end e o empacota como recursos estáticos. O cofre os serve na mesma
     origem da API. Não existe CORS, e o deploy continua sendo um só.
   - O plugin de build e as dependências de npm entram no PR do esqueleto, cada uma explicada, com
     aprovação humana (AGENTS.md).
2. **Só o escopo `admin`, e nenhum valor de segredo na tela.**
   - A v1 do console é para administrar: clientes, políticas, rotação, incidente e auditoria. Esses
     endpoints já não devolvem valores de segredo.
   - Um explorador de segredos para o escopo `client` põe valores na tela e pede uma decisão própria.
     Ele fica fora desta ADR.
3. **Sessão no servidor, trocada pela API key uma única vez (padrão BFF).**
   - `POST /v1/session` recebe a API key de admin no cabeçalho `Authorization`, como as outras rotas, e
     responde com um cookie de sessão. A API key não é guardada pelo navegador nem devolvida.
   - O cookie é `__Host-evs`, com `HttpOnly`, `Secure`, `SameSite=Strict` e `Path=/`. O JavaScript não
     consegue lê-lo.
   - O valor é um identificador opaco e aleatório de 256 bits. O servidor guarda só o hash dele, junto do
     id do cliente e dos horários. A sessão expira após **15 minutos sem uso** e, de qualquer jeito, após
     **8 horas**. Um login sempre cria uma sessão nova (sem fixação de sessão).
   - A cada requisição o cofre recarrega o cliente da sessão e recusa se a API key dele foi revogada.
     Revogar a chave encerra as sessões na hora.
   - `GET /v1/session` responde quem é o admin da sessão, quando ela expira e o token CSRF (decisão 4).
     O SPA a chama ao abrir e depois de cada recarga da página, que apaga o que estava na memória. Outra
     origem não consegue ler essa resposta, porque o cofre não habilita CORS.
   - `DELETE /v1/session` encerra a sessão no servidor e apaga o cookie.
   - As sessões ficam **em memória**, como o rate limiting: o cofre roda numa instância só. Reiniciar o
     cofre desloga todo mundo.
   - Clientes de máquina continuam usando `Authorization: Bearer evk_…`, sem mudança. Uma requisição
     autenticada por sessão nunca alcança as rotas de segredo, que seguem exigindo escopo `client`.
4. **Defesa contra requisições forjadas.**
   - `SameSite=Strict` impede o navegador de mandar o cookie a partir de outro site.
   - Além disso, toda requisição autenticada por cookie que muda estado (`POST`, `PUT`, `DELETE`) exige o
     cabeçalho `X-CSRF-Token`. O token é aleatório e nasce com a sessão. Ele volta no corpo do login e
     de `GET /v1/session`, e o SPA o guarda só na memória, nunca no `localStorage` nem num cookie legível
     por script. O cofre também confere o `Origin` contra a própria origem.
   - O console nunca é exibido dentro de um frame (`frame-ancestors 'none'`).
5. **Cabeçalhos de segurança em toda resposta do console.**
   - CSP sem nada inline: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;
     font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`.
   - As fontes (Geist) são servidas pelo cofre, e não pelo Google Fonts, para caber na CSP.
   - `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` e `Cache-Control: no-store` nas
     respostas da API.
   - No código do SPA, nada de `dangerouslySetInnerHTML` nem `eval`, verificado no lint do CI.
6. **Abrir e encerrar sessão entram na trilha de auditoria**, com o cliente e o resultado, inclusive o
   login recusado. Um login recusado conta como falha de autenticação no limite por IP (T9).
7. **A arquitetura da ADR-0003 não muda.**
   - A sessão é um detalhe do adapter de entrada `adapters.in.web`. `domain` e `application` não sabem que
     ela existe.
   - O front-end fica fora de `src/main/java` e não entra nas regras do ArchUnit.

## Consequências

- ✅ Um XSS no console não leva nenhuma credencial reutilizável: a API key nunca chega ao navegador, e o
  cookie é `HttpOnly` (T10).
- ✅ Revogar uma API key derruba as sessões abertas com ela na requisição seguinte.
- ✅ A mesma origem dispensa CORS e permite uma CSP estrita (`'self'`).
- ✅ Os componentes são código no repositório: passam por revisão e não mudam sozinhos num CDN.
- ⚠️ **Um XSS ainda age como o admin enquanto a página está aberta.** Ele não rouba a credencial, mas pode
  usar a sessão. A CSP sem inline, o escape padrão do React e o lint reduzem essa chance; não a zeram.
- ⚠️ **Cadeia de suprimentos do npm (T13).** As dependências de build e de runtime do SPA viram superfície
  de ataque. Ela é mitigada com lockfile, versões fixas, build no CI e Dependabot, mas não eliminada.
- ⚠️ O build passa a exigir Node, além do JDK, no CI e em quem compila.
- ⚠️ As sessões em memória somem num reinício e não servem para mais de uma instância. Isso combina com o
  limite já declarado de instância única.
- ⚠️ A API ganha um segundo jeito de autenticar. Cada rota precisa deixar claro qual dos dois aceita, e os
  testes precisam provar que uma sessão não alcança as rotas de segredo.

## Alternativas consideradas

- **API key no `localStorage`** — rejeitada: um XSS a lê e ela continua valendo depois do ataque.
- **API key só na memória do SPA, sem sessão** — rejeitada: um XSS ainda a lê, e cada recarga da página
  pede a chave de novo.
- **JWT assinado no lugar da sessão** — rejeitada: não há como revogar um token antes de expirar sem
  guardar estado no servidor, e guardar estado é justamente a sessão.
- **Páginas renderizadas no servidor (Thymeleaf + htmx)** — considerada. Elimina o build de JS e reduz a
  superfície de npm, mas entrega uma experiência mais limitada que a do protótipo aprovado. Continua sendo a
  saída se a cadeia de suprimentos do npm se mostrar cara demais.
- **Front-end num serviço separado** — rejeitada: exige CORS, dois deploys e uma origem a mais para proteger.
- **Login com SSO/OIDC** — fora do escopo agora. A sessão BFF é o mesmo formato que um login OIDC usaria
  depois, sem mudar o front-end.

## Histórico

| Data | Mudança | Origem |
|---|---|---|
| 26/12/2026 | Decisão original. | Protótipo do console aprovado após a v1.0.0 |
