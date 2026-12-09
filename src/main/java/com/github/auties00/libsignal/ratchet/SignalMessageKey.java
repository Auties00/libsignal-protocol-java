package com.github.auties00.libsignal.ratchet;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.model.ProtobufFieldPresence;
import com.github.auties00.daedalus.protobuf.model.ProtobufVersion;
import com.github.auties00.daedalus.typesystem.jdk.support.javax.crypto.SecretKeyMixinSpec;

import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;
import java.util.Objects;

/**
 * The keys that encrypt and authenticate one message of a session.
 *
 * <p>Wire layout: {@code 1: uint32 counter}, {@code 2: bytes cipherKey}, {@code 3: bytes macKey},
 * {@code 4: bytes iv}.
 *
 * @param counter   the index of the message in its chain
 * @param cipherKey the AES-256 key
 * @param macKey    the HMAC-SHA256 key
 * @param iv        the AES-CBC initialization vector
 */
@ProtobufMessage(version = ProtobufVersion.EDITION_2023)
public record SignalMessageKey(
        @ProtobufMessage.Uint32Field(index = 1, fieldPresence = ProtobufFieldPresence.IMPLICIT)
        int counter,
        @ProtobufMessage.BytesField(index = 2)
        @SecretKeyMixinSpec.Parameters(algorithm = "AES")
        SecretKeySpec cipherKey,
        @ProtobufMessage.BytesField(index = 3)
        @SecretKeyMixinSpec.Parameters(algorithm = "HmacSHA256")
        SecretKeySpec macKey,
        @ProtobufMessage.BytesField(index = 4)
        IvParameterSpec iv
) {
    // IvParameterSpec has identity equality, so the vector is compared by content
    @Override
    public boolean equals(Object o) {
        return o == this || o instanceof SignalMessageKey that
                && counter == that.counter
                && Objects.equals(cipherKey, that.cipherKey)
                && Objects.equals(macKey, that.macKey)
                && Arrays.equals(iv == null ? null : iv.getIV(), that.iv == null ? null : that.iv.getIV());
    }

    @Override
    public int hashCode() {
        return Objects.hash(counter, cipherKey, macKey, iv == null ? 0 : Arrays.hashCode(iv.getIV()));
    }
}
