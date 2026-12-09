package com.github.auties00.libsignal.state;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.model.ProtobufFieldPresence;
import com.github.auties00.daedalus.protobuf.model.ProtobufVersion;
import com.github.auties00.libsignal.key.SignalIdentityPrivateKey;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;

/**
 * A key exchange this side started and the other side has not completed.
 *
 * <p>Wire layout: {@code 1: uint32 sequence}, {@code 2..7: bytes} keys.
 */
@ProtobufMessage(version = ProtobufVersion.EDITION_2023)
public record SignalPendingKeyExchange(
        @ProtobufMessage.Uint32Field(index = 1, fieldPresence = ProtobufFieldPresence.IMPLICIT)
        int sequence,
        @ProtobufMessage.BytesField(index = 2)
        SignalIdentityPublicKey localBaseKey,
        @ProtobufMessage.BytesField(index = 3)
        SignalIdentityPrivateKey localBaseKeyPrivate,
        @ProtobufMessage.BytesField(index = 4)
        SignalIdentityPublicKey localRatchetKey,
        @ProtobufMessage.BytesField(index = 5)
        SignalIdentityPrivateKey localRatchetKeyPrivate,
        @ProtobufMessage.BytesField(index = 6)
        SignalIdentityPublicKey localIdentityKey,
        @ProtobufMessage.BytesField(index = 7)
        SignalIdentityPrivateKey localIdentityKeyPrivate
) {
}
