package com.github.auties00.libsignal.ratchet;

import com.github.auties00.curve25519.Curve25519;
import com.github.auties00.daedalus.typesystem.annotation.TypeDeserializer;
import com.github.auties00.daedalus.typesystem.annotation.TypeSerializer;
import com.github.auties00.libsignal.key.SignalIdentityPrivateKey;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;
import com.github.auties00.libsignal.util.HKDF;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.util.Objects;


public final class SignalRootKey {
    private static final byte[] CHAIN_INFO = "WhisperRatchet".getBytes(StandardCharsets.UTF_8);

    private final SignalIdentityPublicKey key;

    private SignalRootKey(SignalIdentityPublicKey key) {
        this.key = key;
    }

    @TypeDeserializer
    public static SignalRootKey of(byte[] key) {
        return new SignalRootKey(SignalIdentityPublicKey.ofDirect(key));
    }

    public static SignalRootKey of(SignalIdentityPublicKey receiverRootKeyData) {
        return new SignalRootKey(receiverRootKeyData);
    }

    public SignalIdentityPublicKey key() {
        return key;
    }

    // Written as the type-prefixed 33-byte form, as earlier releases did; of(byte[]) reads both forms
    @TypeSerializer
    public byte[] toSerialized() {
        return key.toSerialized();
    }

    public Chain createChain(int version, Mac mac, SignalIdentityPrivateKey ourRatchetKey, SignalIdentityPublicKey theirRatchetKey) {
        try {
            var sharedSecret = Curve25519.sharedKey(ourRatchetKey.toEncodedPoint(), theirRatchetKey.toEncodedPoint());
            var senderDerivedSecrets = HKDF.deriveSecrets(version, mac, sharedSecret, key.toEncodedPoint(), CHAIN_INFO, 64);
            var rootKeyData = SignalIdentityPublicKey.ofCopy(senderDerivedSecrets, 0, 32);
            var rootKey = new SignalRootKey(rootKeyData);
            var chainKeyData = new SecretKeySpec(senderDerivedSecrets, 32, 32, "HmacSHA256");
            var senderChainKey = new SignalChainKey(0, chainKeyData);
            return new Chain(rootKey, senderChainKey);
        }catch (InvalidKeyException e) {
            throw new InternalError(e);
        }
    }

    @Override
    public boolean equals(Object o) {
        return o == this || o instanceof SignalRootKey that && Objects.equals(key, that.key);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(key);
    }

    @Override
    public String toString() {
        return "SignalRootKey[key=" + key + ']';
    }

    public static final class Chain {
        private final SignalRootKey rootKey;
        private final SignalChainKey chainKey;

        private Chain(SignalRootKey rootKey, SignalChainKey chainKey) {
            this.rootKey = rootKey;
            this.chainKey = chainKey;
        }

        public SignalRootKey rootKey() {
            return rootKey;
        }

        public SignalChainKey chainKey() {
            return chainKey;
        }
    }
}
