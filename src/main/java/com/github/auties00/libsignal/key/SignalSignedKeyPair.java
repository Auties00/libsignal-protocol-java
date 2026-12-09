package com.github.auties00.libsignal.key;

import com.github.auties00.curve25519.Curve25519;
import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.model.ProtobufFieldPresence;
import com.github.auties00.daedalus.protobuf.model.ProtobufVersion;

import java.util.Arrays;
import java.util.Objects;

/**
 * A signed pre-key: a key pair whose serialized public key is signed by the identity key.
 *
 * <p>Wire layout: {@code 1: int32 id}, {@code 2: SignalIdentityKeyPair keyPair}, {@code 3: bytes signature}.
 *
 * @param id        the signed pre-key id
 * @param keyPair   the key pair, never {@code null}
 * @param signature the signature of the serialized public key, never {@code null}
 */
@ProtobufMessage(version = ProtobufVersion.EDITION_2023)
public record SignalSignedKeyPair(
        @ProtobufMessage.Int32Field(index = 1, fieldPresence = ProtobufFieldPresence.IMPLICIT)
        int id,
        @ProtobufMessage.MessageField(index = 2)
        SignalIdentityKeyPair keyPair,
        @ProtobufMessage.BytesField(index = 3)
        byte[] signature
) implements SignalKeyPair {
    public SignalSignedKeyPair {
        Objects.requireNonNull(keyPair, "keyPair cannot be null");
        Objects.requireNonNull(signature, "signature cannot be null");
    }

    public static SignalSignedKeyPair of(int id, SignalIdentityKeyPair signatureKey) {
        var keypair = SignalIdentityKeyPair.random();
        var privateKey = signatureKey.privateKey().toEncodedPoint();
        var message = keypair.publicKey().toSerialized();
        var signature = Curve25519.sign(privateKey, message);
        return new SignalSignedKeyPair(id, keypair, signature);
    }

    @Override
    public SignalIdentityPublicKey publicKey() {
        return keyPair.publicKey();
    }

    @Override
    public SignalIdentityPrivateKey privateKey() {
        return keyPair.privateKey();
    }

    @Override
    public boolean equals(Object o) {
        return o == this || o instanceof SignalSignedKeyPair that && SignalSignedKeyPairSpec.of().equals(this, that);
    }

    @Override
    public int hashCode() {
        return SignalSignedKeyPairSpec.of().hashCode(this);
    }

    @Override
    public String toString() {
        return "SignalSignedKeyPair[" +
                "id=" + id + ", " +
                "keyPair=" + keyPair + ", " +
                "signature=" + Arrays.toString(signature) + ']';
    }
}
