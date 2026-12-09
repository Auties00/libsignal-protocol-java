package com.github.auties00.libsignal.fingerprint;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;

import java.util.Arrays;
import java.util.Objects;

/**
 * The fingerprint of the identity keys of one side.
 *
 * <p>Wire layout: {@code 1: bytes content}.
 *
 * @param content the first 32 bytes of the fingerprint hash
 */
@ProtobufMessage
public record SignalLogicalFingerprint(
        @ProtobufMessage.BytesField(index = 1)
        byte[] content
) {
    private static final int LENGTH = 32;

    public SignalLogicalFingerprint {
        Objects.requireNonNull(content, "content cannot be null");
        content = Arrays.copyOf(content, LENGTH);
    }

    @Override
    public boolean equals(Object other) {
        return other == this || other instanceof SignalLogicalFingerprint that && Arrays.equals(content, that.content);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(content);
    }

    @Override
    public String toString() {
        return "SignalLogicalFingerprint[" +
                "content=" + Arrays.toString(content) + ']';
    }
}
