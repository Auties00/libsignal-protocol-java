package com.github.auties00.libsignal;

import com.github.auties00.curve25519.Curve25519;
import com.github.auties00.libsignal.exception.*;
import com.github.auties00.libsignal.key.SignalIdentityKeyPair;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;
import com.github.auties00.libsignal.key.SignalKeyDirection;
import com.github.auties00.libsignal.protocol.*;
import com.github.auties00.libsignal.ratchet.*;
import com.github.auties00.libsignal.state.*;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Objects;
import java.util.OptionalInt;
import java.util.stream.IntStream;

/**
 * Encrypts and decrypts the messages of one-to-one sessions.
 *
 * <p>Session records are immutable: every operation that advances a session stores the new record through
 * {@link SignalProtocolStore#addSession(SignalProtocolAddress, SignalSessionRecord)} before it returns, and an
 * operation that fails stores nothing.
 */
public final class SignalSessionCipher {
    private static final int MAX_MESSAGE_KEYS = 2000;

    private final SignalProtocolStore store;

    public SignalSessionCipher(SignalProtocolStore store) {
        this.store = store;
    }

    public SignalCiphertextMessage encrypt(SignalProtocolAddress remoteAddress, byte[] paddedMessage) {
        try {
            var mac = Mac.getInstance("HmacSHA256");

            var sessionRecord = store.findSessionByAddress(remoteAddress)
                    .orElseThrow(() -> new SignalMissingSessionException(remoteAddress));
            var sessionState = sessionRecord.sessionState();
            var sessionChain = sessionState.findSenderChain()
                    .orElseThrow(() -> new SignalUninitializedSessionException(remoteAddress));
            var chainKey = sessionChain.chainKey();
            var sessionVersion = sessionState.sessionVersionOrDefault();
            var messageKeys = chainKey.toMessageKeys(sessionVersion, mac);
            var senderEphemeral = sessionChain.senderRatchetKey();
            var previousCounter = sessionState.previousCounter();

            var ciphertextBody = cipher(Cipher.ENCRYPT_MODE, messageKeys, paddedMessage);
            SignalCiphertextMessage ciphertextMessage = SignalMessageSpec.of()
                    .newSignalMessageBuilder()
                    .hmacSha256(mac)
                    .version(sessionVersion)
                    .senderRatchetKey(senderEphemeral)
                    .counter(chainKey.index())
                    .previousCounter(previousCounter)
                    .ciphertext(ciphertextBody)
                    .localIdentityKey(sessionState.localIdentityPublic())
                    .remoteIdentityKey(sessionState.remoteIdentityPublic())
                    .macKey(messageKeys.macKey())
                    .build();
            var pendingPreKey = sessionState.findPendingPreKey();
            if (pendingPreKey.isPresent()) {
                var localRegistrationId = sessionState.localRegistrationId();
                ciphertextMessage = SignalPreKeyMessageSpec.of()
                        .newSignalPreKeyMessageBuilder()
                        .version(sessionVersion)
                        .preKeyId(pendingPreKey.get().preKeyId())
                        .baseKey(pendingPreKey.get().baseKey())
                        .identityKey(sessionState.localIdentityPublic())
                        .serializedSignalMessage(ciphertextMessage.toSerialized())
                        .registrationId(localRegistrationId)
                        .signedPreKeyId(pendingPreKey.get().signedKeyId())
                        .build();
            }

            var result = chainKey.next(mac);
            var nextState = sessionState.withSenderChain(sessionChain.withChainKey(result));

            if (!store.isTrustedIdentity(remoteAddress, sessionState.remoteIdentityPublic(), SignalKeyDirection.OUTGOING)) {
                throw new SignalUntrustedIdentityException(remoteAddress);
            }

            store.addTrustedIdentity(remoteAddress, sessionState.remoteIdentityPublic());

            store.addSession(remoteAddress, sessionRecord.withSessionState(nextState));

            return ciphertextMessage;
        }catch (GeneralSecurityException exception) {
            throw new SignalEncryptException(exception);
        }
    }

    public byte[] decrypt(SignalProtocolAddress remoteAddress, SignalPreKeyMessage ciphertext) {
        var sessionRecord = store.findSessionByAddress(remoteAddress)
                .orElseGet(SignalSessionRecord::new);
        var processed = process(remoteAddress, sessionRecord, ciphertext);
        var decrypted = decrypt(remoteAddress, processed.record(), ciphertext.signalMessage());

        store.addSession(remoteAddress, decrypted.record());

        var unsignedPreKeyId = processed.unsignedPreKeyId();
        if (unsignedPreKeyId.isPresent()) {
            if (!store.removePreKey(unsignedPreKeyId.getAsInt())) {
                throw new SignalDecryptException("Key was not removed");
            }
        }

        return decrypted.plaintext();
    }

    public byte[] decrypt(SignalProtocolAddress remoteAddress, SignalMessage ciphertext) {
        var sessionRecord = store.findSessionByAddress(remoteAddress)
                .orElseThrow(() -> new SignalMissingSessionException(remoteAddress));
        var decrypted = decrypt(remoteAddress, sessionRecord, ciphertext);
        var theirIdentityKey = decrypted.record().sessionState().remoteIdentityPublic();
        if (!store.isTrustedIdentity(remoteAddress, theirIdentityKey, SignalKeyDirection.INCOMING)) {
            throw new SignalUntrustedIdentityException(remoteAddress);
        }

        store.addTrustedIdentity(remoteAddress, theirIdentityKey);

        store.addSession(remoteAddress, decrypted.record());

        return decrypted.plaintext();
    }

    private RecordDecryption decrypt(SignalProtocolAddress remoteAddress, SignalSessionRecord sessionRecord, SignalMessage ciphertext) {
        SignalException currentStateException;
        try {
            var result = decrypt(remoteAddress, sessionRecord.sessionState(), ciphertext);
            return new RecordDecryption(sessionRecord.withSessionState(result.state()), result.plaintext());
        } catch (SignalDuplicateMessageException exception) {
            throw exception;
        } catch (SignalException exception) {
            currentStateException = exception;
        }

        var previousStates = sessionRecord.previousStates();
        var result = IntStream.range(0, previousStates.size())
                .parallel()
                .mapToObj(index -> tryDecrypt(remoteAddress, ciphertext, index, previousStates.get(index)))
                .filter(entry -> entry != DecryptionPromotionResult.ERROR)
                .findFirst()
                .orElseThrow(() -> new SignalDecryptException("No valid sessions to decrypt message from " + remoteAddress, currentStateException));
        return new RecordDecryption(sessionRecord.withPromotedState(result.index(), result.state()), result.data());
    }

    private DecryptionPromotionResult tryDecrypt(SignalProtocolAddress remoteAddress, SignalMessage ciphertext, int index, SignalSessionState promotedState) {
        try {
            var result = decrypt(remoteAddress, promotedState, ciphertext);
            return new DecryptionPromotionResult(index, result.state(), result.plaintext());
        } catch (SignalException _) {
            return DecryptionPromotionResult.ERROR;
        }
    }

    private record DecryptionPromotionResult(int index, SignalSessionState state, byte[] data) {
        private static final DecryptionPromotionResult ERROR = new DecryptionPromotionResult(-1, null, null);
    }

    private record StateDecryption(SignalSessionState state, byte[] plaintext) {

    }

    private record RecordDecryption(SignalSessionRecord record, byte[] plaintext) {

    }

    private StateDecryption decrypt(SignalProtocolAddress remoteAddress, SignalSessionState sessionState, SignalMessage ciphertextMessage) {
        try {
            if (sessionState.senderChain() == null) {
                throw new SignalUninitializedSessionException(remoteAddress);
            }

            if (!Objects.equals(ciphertextMessage.version(), sessionState.sessionVersionOrDefault())) {
                throw new SignalDecryptException(String.format("Message version %d, but session version %d",
                        ciphertextMessage.version(),
                        sessionState.sessionVersionOrDefault()));
            }

            var mac = Mac.getInstance("HmacSHA256");

            var theirEphemeral = ciphertextMessage.senderRatchetKey();
            var counter = ciphertextMessage.counter();
            var chainState = getOrCreateChainKey(mac, remoteAddress, sessionState, theirEphemeral);
            var keysState = getOrCreateMessageKeys(mac, chainState.state(), theirEphemeral, chainState.chainKey(), counter);
            var messageKeys = keysState.messageKey();

            ciphertextMessage.verifyMac(mac,
                    sessionState.remoteIdentityPublic(),
                    sessionState.localIdentityPublic(),
                    messageKeys.macKey());

            var plaintext = cipher(Cipher.DECRYPT_MODE, messageKeys, ciphertextMessage.ciphertext());

            return new StateDecryption(keysState.state().withPendingPreKey(null), plaintext);
        }catch (GeneralSecurityException exception) {
            throw new SignalDecryptException(exception);
        }
    }

    private record ChainKeyState(SignalSessionState state, SignalChainKey chainKey) {

    }

    private record MessageKeyState(SignalSessionState state, SignalMessageKey messageKey) {

    }

    private ChainKeyState getOrCreateChainKey(Mac mac, SignalProtocolAddress remoteAddress, SignalSessionState sessionState, SignalIdentityPublicKey theirEphemeral) {
        var existing = sessionState.findReceiverChain(theirEphemeral);
        if (existing.isPresent()) {
            return new ChainKeyState(sessionState, existing.get().chainKey());
        }

        var sessionVersion = sessionState.sessionVersionOrDefault();
        var rootKey = sessionState.rootKey();
        var ourEphemeral = sessionState.findSenderChain()
                .orElseThrow(() -> new SignalUninitializedSessionException(remoteAddress))
                .senderRatchetKeyPrivate();
        var receiverChain = rootKey.createChain(sessionVersion, mac, ourEphemeral, theirEphemeral);
        var ourNewEphemeral = SignalIdentityKeyPair.random();
        var senderChain = receiverChain.rootKey()
                .createChain(sessionVersion, mac, ourNewEphemeral.privateKey(), theirEphemeral);
        var sessionReceiverChain = new SignalSessionChain(theirEphemeral, null, receiverChain.chainKey());
        var previousCounter = sessionState.findSenderChain()
                .map(SignalSessionChain::chainKey)
                .map(entry -> entry.index() <= 0 ? 0 : entry.index() - 1)
                .orElse(0);
        var sessionSenderChain = new SignalSessionChain(ourNewEphemeral.publicKey(), ourNewEphemeral.privateKey(), senderChain.chainKey());
        var nextState = sessionState.withRootKey(senderChain.rootKey())
                .withReceiverChain(sessionReceiverChain)
                .withPreviousCounter(previousCounter)
                .withSenderChain(sessionSenderChain);
        return new ChainKeyState(nextState, receiverChain.chainKey());
    }

    private MessageKeyState getOrCreateMessageKeys(Mac mac, SignalSessionState sessionState, SignalIdentityPublicKey theirEphemeral, SignalChainKey chainKey, int counter) {
        var receiverChain = sessionState.findReceiverChain(theirEphemeral)
                .orElseThrow(() -> new SignalMissingReceiverChainException(theirEphemeral));
        if (chainKey.index() > counter) {
            var messageKey = receiverChain.findMessageKey(counter)
                    .orElseThrow(() -> new SignalDuplicateMessageException(chainKey.index(), counter));
            return new MessageKeyState(sessionState.withUpdatedReceiverChain(receiverChain.withoutMessageKey(counter)), messageKey);
        }

        if (counter - chainKey.index() > MAX_MESSAGE_KEYS) {
            throw new SignalDecryptException("Over " + MAX_MESSAGE_KEYS + " messages into the future!");
        }

        var sessionVersion = sessionState.sessionVersionOrDefault();
        var currentChainKey = chainKey;
        var skipped = new ArrayList<SignalMessageKey>();
        while (currentChainKey.index() < counter) {
            skipped.add(currentChainKey.toMessageKeys(sessionVersion, mac));
            currentChainKey = currentChainKey.next(mac);
        }

        var updatedChain = receiverChain.withMessageKeys(skipped)
                .withChainKey(currentChainKey.next(mac));
        return new MessageKeyState(sessionState.withUpdatedReceiverChain(updatedChain), currentChainKey.toMessageKeys(sessionVersion, mac));
    }

    private byte[] cipher(int mode, SignalMessageKey messageKeys, byte[] text) throws GeneralSecurityException {
        var cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(
                mode,
                messageKeys.cipherKey(),
                messageKeys.iv()
        );
        return cipher.doFinal(text);
    }

    private record ProcessedRecord(SignalSessionRecord record, OptionalInt unsignedPreKeyId) {

    }

    private ProcessedRecord process(SignalProtocolAddress remoteAddress, SignalSessionRecord sessionRecord, SignalPreKeyMessage message) {
        var theirIdentityKey = message.identityKey();
        if (!store.isTrustedIdentity(remoteAddress, theirIdentityKey, SignalKeyDirection.INCOMING)) {
            throw new SignalUntrustedIdentityException(remoteAddress);
        }

        var processed = processV3(sessionRecord, message);
        store.addTrustedIdentity(remoteAddress, theirIdentityKey);
        return processed;
    }

    private ProcessedRecord processV3(SignalSessionRecord sessionRecord, SignalPreKeyMessage message) {
        if (sessionRecord.hasSessionState(message.version(), message.baseKey().toSerialized())) {
            return new ProcessedRecord(sessionRecord, OptionalInt.empty());
        }

        var ourSignedPreKey = store.findSignedPreKeyById(message.signedPreKeyId())
                .orElseThrow(() -> new SignalMissingSignedPreKeyException(message.signedPreKeyId()));
        var parameters = SignalBobParametersSpec.of().newBuilder()
                .theirBaseKey(message.baseKey())
                .theirIdentityKey(message.identityKey())
                .ourIdentityKey(store.identityKeyPair())
                .ourSignedPreKey(ourSignedPreKey.keyPair())
                .ourRatchetKey(ourSignedPreKey.keyPair());

        message.preKeyId().ifPresent(preKeyId -> {
            var preKey = store.findPreKeyById(preKeyId)
                    .orElseThrow(() -> new SignalMissingPreKeyException(preKeyId));
            parameters.ourOneTimePreKey(preKey.keyPair());
        });

        var record = sessionRecord.isFresh() ? sessionRecord : sessionRecord.withArchivedCurrentState();

        var sessionState = SignalRatchetingSession.initializeSession(record.sessionState(), parameters.build());
        var initializedState = SignalSessionStateSpec.of().newBuilder(sessionState)
                .localRegistrationId(store.registrationId())
                .remoteRegistrationId(message.registrationId())
                .baseKey(message.baseKey().toSerialized())
                .build();

        return new ProcessedRecord(record.withSessionState(initializedState), message.preKeyId());
    }

    public void process(SignalProtocolAddress remoteAddress, SignalPreKeyBundle preKey) {
        if (!store.isTrustedIdentity(remoteAddress, preKey.identityKey(), SignalKeyDirection.OUTGOING)) {
            throw new SignalUntrustedIdentityException(remoteAddress);
        }

        var theirSignedPreKey = preKey.signedPreKeyPublic();
        if (theirSignedPreKey == null) {
            throw new SignalSessionInitializationException("No signed prekey in bundle");
        }

        if (!Curve25519.verifySignature(preKey.identityKey().toEncodedPoint(),
                theirSignedPreKey.toSerialized(),
                preKey.signedPreKeySignature())) {
            throw new SignalInvalidSignatureException("Invalid signature on device key");
        }

        var sessionRecord = store.findSessionByAddress(remoteAddress)
                .orElseGet(SignalSessionRecord::new);

        var ourBaseKey = SignalIdentityKeyPair.random();

        var theirOneTimePreKey = preKey.preKeyPublic();
        var theirOneTimePreKeyId = theirOneTimePreKey != null ? preKey.preKeyId() : null;

        var parameters = SignalAliceParametersSpec.of().newBuilder()
                .ourBaseKey(ourBaseKey)
                .ourIdentityKey(store.identityKeyPair())
                .theirIdentityKey(preKey.identityKey())
                .theirSignedPreKey(theirSignedPreKey)
                .theirRatchetKey(theirSignedPreKey)
                .theirOneTimePreKey(theirOneTimePreKey)
                .build();

        var record = sessionRecord.isFresh() ? sessionRecord : sessionRecord.withArchivedCurrentState();

        var sessionState = SignalRatchetingSession.initializeSession(record.sessionState(), parameters);

        var pendingPreKey = new SignalPendingPreKey(theirOneTimePreKeyId, ourBaseKey.publicKey(), preKey.signedPreKeyId());

        var initializedState = SignalSessionStateSpec.of().newBuilder(sessionState)
                .pendingPreKey(pendingPreKey)
                .localRegistrationId(store.registrationId())
                .remoteRegistrationId(preKey.registrationId())
                .baseKey(ourBaseKey.publicKey().toSerialized())
                .build();

        store.addTrustedIdentity(remoteAddress, preKey.identityKey());

        store.addSession(remoteAddress, record.withSessionState(initializedState));
    }
}
