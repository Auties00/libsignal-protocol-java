package com.github.auties00.libsignal.key;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.model.ProtobufFieldPresence;
import com.github.auties00.daedalus.protobuf.model.ProtobufVersion;

import java.util.Objects;

/**
 * A one-time pre-key.
 *
 * <p>Wire layout: {@code 1: int32 id}, {@code 2: SignalIdentityKeyPair keyPair}.
 *
 * @param id      the pre-key id
 * @param keyPair the key pair, never {@code null}
 */
@ProtobufMessage(version = ProtobufVersion.EDITION_2023)
public record SignalPreKeyPair(
        @ProtobufMessage.Int32Field(index = 1, fieldPresence = ProtobufFieldPresence.IMPLICIT)
        int id,
        @ProtobufMessage.MessageField(index = 2)
        SignalIdentityKeyPair keyPair
) implements SignalKeyPair {
    public SignalPreKeyPair {
        Objects.requireNonNull(keyPair, "keyPair cannot be null");
    }

    public static SignalPreKeyPair random(int id) {
        return new SignalPreKeyPair(id, SignalIdentityKeyPair.random());
    }

    @Override
    public SignalIdentityPublicKey publicKey() {
        return keyPair.publicKey();
    }

    @Override
    public SignalIdentityPrivateKey privateKey() {
        return keyPair.privateKey();
    }
}
