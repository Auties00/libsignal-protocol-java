package com.github.auties00.libsignal.groups;

import com.github.auties00.libsignal.SignalProtocolStore;
import com.github.auties00.libsignal.exception.SignalDecryptException;
import com.github.auties00.libsignal.exception.SignalDuplicateMessageException;
import com.github.auties00.libsignal.exception.SignalEncryptException;
import com.github.auties00.libsignal.exception.SignalMissingSenderKeyException;
import com.github.auties00.libsignal.exception.SignalMissingSenderKeyStateException;
import com.github.auties00.libsignal.groups.ratchet.SignalSenderMessageKey;
import com.github.auties00.libsignal.groups.state.SignalSenderKeyRecord;
import com.github.auties00.libsignal.groups.state.SignalSenderKeyState;
import com.github.auties00.libsignal.key.SignalIdentityKeyPair;
import com.github.auties00.libsignal.protocol.*;
import com.github.auties00.libsignal.util.HKDF;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;

/**
 * Encrypts and decrypts group messages with sender keys.
 *
 * <p>Sender key records are immutable: every operation that advances a record stores the new record through
 * {@link SignalProtocolStore#addSenderKey(SignalSenderKeyName, SignalSenderKeyRecord)} before it returns.
 */
public final class SignalGroupCipher {
    private static final SecureRandom RANDOM;

    private static final int MAX_MESSAGE_KEYS = 2000;
    private static final byte[] GROUP_INFO = "WhisperGroup".getBytes(StandardCharsets.UTF_8);

    static {
        try {
            RANDOM = SecureRandom.getInstanceStrong();
        } catch (NoSuchAlgorithmException error) {
            throw new InternalError("No strong secure random available", error);
        }
    }

    private final SignalProtocolStore store;

    public SignalGroupCipher(SignalProtocolStore store) {
        this.store = store;
    }

    public SignalCiphertextMessage encrypt(SignalSenderKeyName senderKeyId, byte[] paddedPlaintext) {
        try {
            var record = store.findSenderKeyByName(senderKeyId)
                    .orElseThrow(() -> new SignalMissingSenderKeyException(senderKeyId));
            var senderKeyState = record.findSenderKeyState()
                    .orElseThrow(() -> new SignalMissingSenderKeyStateException(senderKeyId));
            var senderKey = senderKeyState.senderChainKey();
            var mac = Mac.getInstance("HmacSHA256");
            var messageKeys = senderKey.toSenderMessageKey(mac);
            var ciphertext = cipher(Cipher.ENCRYPT_MODE, mac, messageKeys, paddedPlaintext);
            var senderKeyMessage = SignalSenderKeyMessageSpec.of()
                    .newSignalSenderKeyMessageBuilder()
                    .version(SignalCiphertextMessage.CURRENT_VERSION)
                    .id(senderKeyState.id())
                    .iteration(senderKey.iteration())
                    .cipherText(ciphertext)
                    .signaturePrivateKey(senderKeyState.signatureKey().privateKey())
                    .build();
            var nextSenderChainKey = senderKey.next(mac);
            store.addSenderKey(senderKeyId, record.withUpdatedSenderKeyState(senderKeyState.withSenderChainKey(nextSenderChainKey)));
            return senderKeyMessage;
        } catch (GeneralSecurityException exception) {
            throw new SignalEncryptException(exception);
        }
    }

    public byte[] decrypt(SignalSenderKeyName senderKeyId, byte[] senderKeyMessageBytes) {
        try {
            var mac = Mac.getInstance("HmacSHA256");
            var record = store.findSenderKeyByName(senderKeyId)
                    .orElseThrow(() -> new SignalMissingSenderKeyException(senderKeyId));
            var senderKeyMessage = SignalSenderKeyMessage.ofSerialized(senderKeyMessageBytes);
            var senderKeyState = record.findSenderKeyStateById(senderKeyMessage.id())
                    .orElseThrow(() -> new SignalMissingSenderKeyStateException(senderKeyId, senderKeyMessage.id()));
            if (!senderKeyMessage.verifySignature(senderKeyState.signatureKey().publicKey())) {
                throw new SignalDecryptException("Invalid signature!");
            }
            var senderKey = getSenderKey(mac, senderKeyState, senderKeyMessage.iteration());
            var plaintext = cipher(Cipher.DECRYPT_MODE, mac, senderKey.messageKey(), senderKeyMessage.cipherText());
            store.addSenderKey(senderKeyId, record.withUpdatedSenderKeyState(senderKey.state()));
            return plaintext;
        } catch (GeneralSecurityException exception) {
            throw new SignalDecryptException(exception);
        }
    }

    private byte[] cipher(int mode, Mac mac, SignalSenderMessageKey messageKeys, byte[] text) throws GeneralSecurityException {
        var chunks = HKDF.deriveSecrets(SignalCiphertextMessage.CURRENT_VERSION, mac, messageKeys.seed(), GROUP_INFO, 48);
        var iv = new IvParameterSpec(chunks, 0, 16);
        var cipherKey = new SecretKeySpec(chunks, 16, 32, "AES");
        var cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(mode, cipherKey, iv);
        return cipher.doFinal(text);
    }

    private SenderKey getSenderKey(Mac mac, SignalSenderKeyState senderKeyState, int iteration) {
        var senderChainKey = senderKeyState.senderChainKey();
        var currentSenderChainKey = senderChainKey.iteration();

        if (currentSenderChainKey > iteration) {
            var messageKey = senderKeyState.findMessageKey(iteration)
                    .orElseThrow(() -> new SignalDuplicateMessageException(currentSenderChainKey, iteration));
            return new SenderKey(senderKeyState.withoutMessageKey(iteration), messageKey);
        }

        if (iteration - currentSenderChainKey > MAX_MESSAGE_KEYS) {
            throw new SignalDecryptException("Over " + MAX_MESSAGE_KEYS + " messages into the future!");
        }

        var skipped = new ArrayList<SignalSenderMessageKey>();
        while (senderChainKey.iteration() < iteration) {
            skipped.add(senderChainKey.toSenderMessageKey(mac));
            senderChainKey = senderChainKey.next(mac);
        }

        var nextState = senderKeyState.withMessageKeys(skipped)
                .withSenderChainKey(senderChainKey.next(mac));
        return new SenderKey(nextState, senderChainKey.toSenderMessageKey(mac));
    }

    private record SenderKey(SignalSenderKeyState state, SignalSenderMessageKey messageKey) {

    }

    public void process(SignalSenderKeyName senderKeyName, SignalSenderKeyDistributionMessage senderKeyDistributionMessage) {
        var senderKeyRecord = store.findSenderKeyByName(senderKeyName)
                .orElseGet(SignalSenderKeyRecord::new);
        var updatedRecord = senderKeyRecord.withSenderKeyState(
                senderKeyDistributionMessage.id(),
                senderKeyDistributionMessage.iteration(),
                senderKeyDistributionMessage.chainKey(),
                senderKeyDistributionMessage.signatureKey()
        );
        store.addSenderKey(senderKeyName, updatedRecord);
    }

    public SignalSenderKeyDistributionMessage create(SignalSenderKeyName senderKeyName) {
        var senderKeyRecord = store.findSenderKeyByName(senderKeyName)
                .orElseGet(SignalSenderKeyRecord::new);
        if (senderKeyRecord.isEmpty()) {
            var senderKeyId = RANDOM.nextInt(Integer.MAX_VALUE);
            var senderKeyBytes = new byte[32];
            RANDOM.nextBytes(senderKeyBytes);
            var secretKey = new SecretKeySpec(senderKeyBytes, "AES");
            senderKeyRecord = senderKeyRecord.withOnlySenderKeyState(
                    senderKeyId,
                    0,
                    secretKey,
                    SignalIdentityKeyPair.random()
            );
            store.addSenderKey(senderKeyName, senderKeyRecord);
        }

        var state = senderKeyRecord.findSenderKeyState()
                .orElseThrow(() -> new SignalMissingSenderKeyStateException(senderKeyName));

        return SignalSenderKeyDistributionMessageSpec.of()
                .newSignalSenderKeyDistributionMessageBuilder()
                .version(SignalCiphertextMessage.CURRENT_VERSION)
                .id(state.id())
                .iteration(state.senderChainKey().iteration())
                .chainKey(new SecretKeySpec(state.senderChainKey().seed().getEncoded(), "AES"))
                .signatureKey(state.signatureKey().publicKey())
                .build();
    }
}
