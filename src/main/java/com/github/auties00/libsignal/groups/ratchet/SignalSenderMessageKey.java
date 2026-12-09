package com.github.auties00.libsignal.groups.ratchet;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.model.ProtobufFieldPresence;
import com.github.auties00.daedalus.protobuf.model.ProtobufVersion;

import java.util.Arrays;

/**
 * The seed of the keys of one group message.
 *
 * <p>Wire layout: {@code 1: uint32 iteration}, {@code 2: bytes seed}.
 *
 * @param iteration the iteration of the message
 * @param seed      the seed the cipher key and IV are derived from
 */
@ProtobufMessage(version = ProtobufVersion.EDITION_2023)
public record SignalSenderMessageKey(
        @ProtobufMessage.Uint32Field(index = 1, fieldPresence = ProtobufFieldPresence.IMPLICIT)
        int iteration,
        @ProtobufMessage.BytesField(index = 2)
        byte[] seed
) {
    @Override
    public boolean equals(Object o) {
        return o == this || o instanceof SignalSenderMessageKey that && SignalSenderMessageKeySpec.of().equals(this, that);
    }

    @Override
    public int hashCode() {
        return SignalSenderMessageKeySpec.of().hashCode(this);
    }

    @Override
    public String toString() {
        return "SignalSenderMessageKey[" +
                "iteration=" + iteration + ", " +
                "seed=" + Arrays.toString(seed) + ']';
    }
}
