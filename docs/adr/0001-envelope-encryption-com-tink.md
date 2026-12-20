# ADR-0001: Envelope encryption com Google Tink

- Status: aceita
- Data: 2026-12

## Contexto

O cofre precisa guardar segredos de modo que um vazamento do banco não exponha nada legível,
e que trocar a chave mestra não exija recifrar todos os segredos.
Implementar criptografia à mão é a fonte mais comum de bugs de segurança.

## Decisão

1. **Envelope encryption**:
   - Cada segredo ganha sua própria **data key (DEK)**: um keyset AEAD do Tink, `AES256_GCM`.
   - O valor do segredo é cifrado com a sua DEK.
   - A DEK é serializada e cifrada (**embrulhada**) com a **chave mestra (KEK)**, também `AES256_GCM`.
   - O banco guarda: o ciphertext, a DEK embrulhada e o id da versão da KEK usada.
2. **Associated data** nas duas camadas = `secretId + ":" + version`, amarrando cada
   ciphertext ao seu registro (ameaça T2).
3. O **Google Tink** é a única biblioteca de criptografia permitida. Nada de uso direto de
   primitivas de `javax.crypto`, nada de modos, IVs ou padding próprios.

## Consequências

- ✅ Um dump do banco contém só ciphertext (ameaça T1).
- ✅ A rotação da KEK só re-embrulha DEKs pequenas; os ciphertexts dos segredos ficam intactos.
- ✅ O Tink escolhe padrões seguros (nonces, tamanhos de chave) e é difícil de usar errado.
- ⚠️ Toda leitura custa duas decifrações. Aceitável nesta escala; medido na semana 5.
- ⚠️ Acrescenta uma dependência cuja API precisa ficar atrás de uma porta do domínio, para que o
  domínio não dependa do Tink diretamente (ver ADR-0003).

## Alternativas consideradas

- **Cifrar cada segredo direto com a chave mestra** — rejeitada: a rotação recifraria
  tudo, e uma única chave protegeria todos os dados sem separação.
- **Criptografia no nível do banco (TDE / pgcrypto)** — rejeitada: o banco guardaria ou veria
  as chaves, então um comprometimento do banco ainda vazaria segredos.
- **JCA pura (`javax.crypto`)** — rejeitada: fácil de usar errado (reuso de IV, modos errados).
