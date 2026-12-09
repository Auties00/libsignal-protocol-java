package com.github.auties00.libsignal.key;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;

import java.util.Objects;

/**
 * A Curve25519 key pair.
 *
 * <p>The private key is {@code null} for a pair that only carries a public key, such as the signature key of a
 * sender key state received from another device.
 *
 * <p>Wire layout: {@code 1: bytes publicKey} (33 bytes, type-prefixed), {@code 2: bytes privateKey} (32 bytes).
 *
 * @param publicKey  the public key, never {@code null}
 * @param privateKey the private key, or {@code null} when unknown
 */
@ProtobufMessage
public record SignalIdentityKeyPair(
        @ProtobufMessage.BytesField(index = 1)
        SignalIdentityPublicKey publicKey,
        @ProtobufMessage.BytesField(index = 2)
        SignalIdentityPrivateKey privateKey
) implements SignalKeyPair {
    public SignalIdentityKeyPair {
        Objects.requireNonNull(publicKey, "publicKey cannot be null");
    }

    public SignalIdentityKeyPair(SignalIdentityPublicKey publicKey) {
        this(publicKey, null);
    }

    public static SignalIdentityKeyPair random() {
        var privateKey = SignalIdentityPrivateKey.random();
        var publicKey = SignalIdentityPublicKey.ofPrivate(privateKey);
        return new SignalIdentityKeyPair(publicKey, privateKey);
    }
}
