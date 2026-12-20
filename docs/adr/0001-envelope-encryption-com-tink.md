# ADR-0001: Envelope encryption com Google Tink

- Status: aceita
- Data: 2026-12

## Contexto

O cofre precisa guardar segredos de modo que um vazamento do banco não exponha nada legível,
e que trocar a chave mestra não exija recifrar todos os segredos.
Implementar criptografia à mão é a fonte mais comum de bugs de segurança.

## Decisão

1. **Envelope encryption**:
   - Cada **versão** de segredo ganha sua própria **data key (DEK)**: um keyset AEAD do Tink, `AES256_GCM`.
     Atualizar um segredo cria uma versão nova, imutável, com DEK nova.
   - O valor daquela versão é cifrado com a sua DEK.
   - A DEK é serializada e cifrada (**embrulhada**) com a **chave mestra (KEK)**, também `AES256_GCM`.
   - O banco guarda, por versão: o ciphertext, a DEK embrulhada e o id da chave da KEK que a embrulhou.
2. **Associated data** nas duas camadas = `secretId + ":" + version`, amarrando cada
   ciphertext ao seu registro (ameaça T2). O `secretId` é o **UUID interno** do segredo, nunca o
   caminho (`payments/stripe-key`): o caminho pode ser renomeado sem invalidar o ciphertext, e o UUID não muda.
3. O **Google Tink** é a única biblioteca de criptografia permitida. Nada de uso direto de
   primitivas de `javax.crypto`, nada de modos, IVs ou padding próprios.

## Consequências

- ✅ Um dump do banco contém só ciphertext (ameaça T1).
- ✅ A rotação da KEK só re-embrulha DEKs pequenas; os ciphertexts dos segredos ficam intactos.
- ✅ O Tink escolhe padrões seguros (nonces, tamanhos de chave) e é difícil de usar errado.
- ✅ Cada DEK cifra um único valor, então o limite de mensagens por chave do AES-GCM com nonce aleatório não se aplica.
- ✅ Apagar uma versão apaga a DEK dela; uma DEK vazada expõe um único valor.
- ⚠️ Toda leitura custa duas decifrações. Aceitável nesta escala; medido na semana 5.
- ⚠️ Acrescenta uma dependência cuja API precisa ficar atrás de uma porta do domínio, para que o
  domínio não dependa do Tink diretamente (ver ADR-0003).

## Alternativas consideradas

- **Cifrar cada segredo direto com a chave mestra** — rejeitada: a rotação recifraria
  tudo, e uma única chave protegeria todos os dados sem separação.
- **Criptografia no nível do banco (TDE / pgcrypto)** — rejeitada: o banco guardaria ou veria
  as chaves, então um comprometimento do banco ainda vazaria segredos.
- **JCA pura (`javax.crypto`)** — rejeitada: fácil de usar errado (reuso de IV, modos errados).

## Histórico

| Data | Mudança | Origem |
|---|---|---|
| 12/2026 | Decisão original. | — |
| 20/12/2026 | A DEK passa a ser por versão de segredo, não por segredo. | Questionamento da Fase 2, Q8 |
| 20/12/2026 | A associated data usa o UUID interno do segredo, não o caminho. | Questionamento da Fase 2, Q9 |
