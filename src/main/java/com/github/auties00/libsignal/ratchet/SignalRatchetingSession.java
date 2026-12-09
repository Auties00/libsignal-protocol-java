package com.github.auties00.libsignal.ratchet;

import com.github.auties00.curve25519.Curve25519;
import com.github.auties00.libsignal.exception.SignalSessionInitializationException;
import com.github.auties00.libsignal.key.SignalIdentityKeyPair;
import com.github.auties00.libsignal.key.SignalIdentityPrivateKey;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;
import com.github.auties00.libsignal.protocol.SignalCiphertextMessage;
import com.github.auties00.libsignal.state.SignalSessionChain;
import com.github.auties00.libsignal.state.SignalSessionState;
import com.github.auties00.libsignal.state.SignalSessionStateSpec;
import com.github.auties00.libsignal.util.HKDF;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Initializes the state of a session from the keys of both sides.
 *
 * <p>Session states are immutable: each method returns a copy of the state it is given, initialized.
 */
public final class SignalRatchetingSession {
    private static final int DISCONTINUITY_BYTES_LENGTH = 32;
    private static final int KEY_AGREEMENT_LENGTH = 32;

    private static final byte[] TEXT_INFO = "WhisperText".getBytes(StandardCharsets.UTF_8);

    private SignalRatchetingSession() {
        throw new UnsupportedOperationException("This is a utility class and cannot be instantiated");
    }

    public static SignalSessionState initializeSession(SignalSessionState sessionState, SignalSymmetricParameters parameters) {
        if (isAlice(parameters.ourBaseKey().publicKey(), parameters.theirBaseKey())) {
            var aliceParameters = SignalAliceParametersSpec.of().newBuilder()
                    .ourBaseKey(parameters.ourBaseKey())
                    .ourIdentityKey(parameters.ourIdentityKey())
                    .theirRatchetKey(parameters.theirRatchetKey())
                    .theirIdentityKey(parameters.theirIdentityKey())
                    .theirSignedPreKey(parameters.theirBaseKey())
                    .build();
            return initializeSession(sessionState, aliceParameters);
        } else {
            var bobParameters = SignalBobParametersSpec.of().newBuilder()
                    .ourIdentityKey(parameters.ourIdentityKey())
                    .ourRatchetKey(parameters.ourRatchetKey())
                    .ourSignedPreKey(parameters.ourBaseKey())
                    .theirBaseKey(parameters.theirBaseKey())
                    .theirIdentityKey(parameters.theirIdentityKey())
                    .build();
            return initializeSession(sessionState, bobParameters);
        }
    }

    private static boolean isAlice(SignalIdentityPublicKey ourKey, SignalIdentityPublicKey theirKey) {
        return ourKey.compareTo(theirKey) < 0;
    }

    public static SignalSessionState initializeSession(SignalSessionState sessionState, SignalAliceParameters parameters) {
        try {
            var sessionVersion = SignalCiphertextMessage.CURRENT_VERSION;

            var sendingRatchetKey = SignalIdentityKeyPair.random();
            var hasOneTimePreKey = parameters.theirOneTimePreKey() != null;
            var offset = 0;
            var secrets = new byte[DISCONTINUITY_BYTES_LENGTH + KEY_AGREEMENT_LENGTH + KEY_AGREEMENT_LENGTH + KEY_AGREEMENT_LENGTH + (hasOneTimePreKey ? KEY_AGREEMENT_LENGTH : 0)];
            offset = writeDiscontinuityBytes(secrets, offset);
            offset = writeKeyAgreement(parameters.ourIdentityKey().privateKey(), parameters.theirSignedPreKey(), secrets, offset);
            offset = writeKeyAgreement(parameters.ourBaseKey().privateKey(), parameters.theirIdentityKey(), secrets, offset);
            offset = writeKeyAgreement(parameters.ourBaseKey().privateKey(), parameters.theirSignedPreKey(), secrets, offset);
            if (hasOneTimePreKey) {
                offset = writeKeyAgreement(parameters.ourBaseKey().privateKey(), parameters.theirOneTimePreKey(), secrets, offset);
            }

            if (offset != secrets.length) {
                throw new InternalError("Offset is not equal to the length of the array");
            }

            var mac = Mac.getInstance("HmacSHA256");
            var derivedKeys = HKDF.deriveSecrets(sessionVersion, mac, secrets, TEXT_INFO, 64);

            var receiverRootKeyData = SignalIdentityPublicKey.ofCopy(derivedKeys, 0, 32);
            var receiverRootKey = SignalRootKey.of(receiverRootKeyData);
            var receiverChainKeyData = new SecretKeySpec(derivedKeys, 32, 32, "HmacSHA256");
            var receiverChainKey = new SignalChainKey(0, receiverChainKeyData);
            var sendingChain = receiverRootKey.createChain(sessionVersion, mac, sendingRatchetKey.privateKey(), parameters.theirRatchetKey());
            return SignalSessionStateSpec.of().newBuilder(sessionState)
                    .sessionVersion(sessionVersion)
                    .remoteIdentityPublic(parameters.theirIdentityKey())
                    .localIdentityPublic(parameters.ourIdentityKey().publicKey())
                    .senderChain(new SignalSessionChain(sendingRatchetKey.publicKey(), sendingRatchetKey.privateKey(), sendingChain.chainKey()))
                    .rootKey(sendingChain.rootKey())
                    .build()
                    .withReceiverChain(new SignalSessionChain(parameters.theirRatchetKey(), null, receiverChainKey));
        } catch (GeneralSecurityException exception) {
            throw new SignalSessionInitializationException(exception);
        }
    }

    public static SignalSessionState initializeSession(SignalSessionState sessionState, SignalBobParameters parameters) {
        try {
            var sessionVersion = SignalCiphertextMessage.CURRENT_VERSION;

            var hasOneTimePreKey = parameters.ourOneTimePreKey() != null;
            var secrets = new byte[DISCONTINUITY_BYTES_LENGTH + KEY_AGREEMENT_LENGTH + KEY_AGREEMENT_LENGTH + KEY_AGREEMENT_LENGTH + (hasOneTimePreKey ? KEY_AGREEMENT_LENGTH : 0)];
            var offset = writeDiscontinuityBytes(secrets, 0);
            offset = writeKeyAgreement(parameters.ourSignedPreKey().privateKey(), parameters.theirIdentityKey(), secrets, offset);
            offset = writeKeyAgreement(parameters.ourIdentityKey().privateKey(), parameters.theirBaseKey(), secrets, offset);
            offset = writeKeyAgreement(parameters.ourSignedPreKey().privateKey(), parameters.theirBaseKey(), secrets, offset);

            if (parameters.ourOneTimePreKey() != null) {
                offset = writeKeyAgreement(parameters.ourOneTimePreKey().privateKey(), parameters.theirBaseKey(), secrets, offset);
            }

            if (offset != secrets.length) {
                throw new InternalError("Offset is not equal to the length of the array");
            }

            var mac = Mac.getInstance("HmacSHA256");
            var senderDerivedSecrets = HKDF.deriveSecrets(sessionVersion, mac, secrets, TEXT_INFO, 64);

            var senderRootKeyData = SignalIdentityPublicKey.ofCopy(senderDerivedSecrets, 0, 32);
            var senderRootKey = SignalRootKey.of(senderRootKeyData);
            var senderChainKeyData = new SecretKeySpec(senderDerivedSecrets, 32, 32, "HmacSHA256");
            var senderChainKey = new SignalChainKey(0, senderChainKeyData);
            var senderChain = new SignalSessionChain(parameters.ourRatchetKey().publicKey(), parameters.ourRatchetKey().privateKey(), senderChainKey);
            return SignalSessionStateSpec.of().newBuilder(sessionState)
                    .sessionVersion(sessionVersion)
                    .remoteIdentityPublic(parameters.theirIdentityKey())
                    .localIdentityPublic(parameters.ourIdentityKey().publicKey())
                    .senderChain(senderChain)
                    .rootKey(senderRootKey)
                    .build();
        } catch (GeneralSecurityException e) {
            throw new SignalSessionInitializationException(e);
        }
    }

    private static int writeKeyAgreement(SignalIdentityPrivateKey privateKey, SignalIdentityPublicKey publicKey, byte[] output, int offset) {
        Curve25519.sharedKey(privateKey.toEncodedPoint(), publicKey.toEncodedPoint(), 0, output, offset);
        return offset + KEY_AGREEMENT_LENGTH;
    }

    private static int writeDiscontinuityBytes(byte[] output, int offset) {
        Arrays.fill(output, 0, DISCONTINUITY_BYTES_LENGTH, (byte) 0xFF);
        return offset + DISCONTINUITY_BYTES_LENGTH;
    }
}
