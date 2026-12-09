package com.github.auties00.libsignal.state;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.model.ProtobufFieldPresence;
import com.github.auties00.daedalus.protobuf.model.ProtobufVersion;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;

/**
 * The public pre-keys a device publishes so that others can start a session with it.
 *
 * <p>Wire layout: {@code 1: uint32 registrationId}, {@code 2: uint32 deviceId}, {@code 3: uint32 preKeyId},
 * {@code 4: bytes preKeyPublic}, {@code 5: uint32 signedPreKeyId}, {@code 6: bytes signedPreKeyPublic},
 * {@code 7: bytes signedPreKeySignature}, {@code 8: bytes identityKey}.
 *
 * @param registrationId        the registration id of the device
 * @param deviceId              the device id
 * @param preKeyId              the one-time pre-key id, or {@code null} when the bundle has no one-time pre-key
 * @param preKeyPublic          the one-time pre-key, or {@code null} when the bundle has none
 * @param signedPreKeyId        the signed pre-key id
 * @param signedPreKeyPublic    the signed pre-key
 * @param signedPreKeySignature the signature of the serialized signed pre-key by the identity key
 * @param identityKey           the identity key of the device
 */
@ProtobufMessage(version = ProtobufVersion.EDITION_2023)
public record SignalPreKeyBundle(
        @ProtobufMessage.Uint32Field(index = 1, fieldPresence = ProtobufFieldPresence.IMPLICIT)
        int registrationId,
        @ProtobufMessage.Uint32Field(index = 2, fieldPresence = ProtobufFieldPresence.IMPLICIT)
        int deviceId,
        @ProtobufMessage.Uint32Field(index = 3)
        Integer preKeyId,
        @ProtobufMessage.BytesField(index = 4)
        SignalIdentityPublicKey preKeyPublic,
        @ProtobufMessage.Uint32Field(index = 5, fieldPresence = ProtobufFieldPresence.IMPLICIT)
        int signedPreKeyId,
        @ProtobufMessage.BytesField(index = 6)
        SignalIdentityPublicKey signedPreKeyPublic,
        @ProtobufMessage.BytesField(index = 7)
        byte[] signedPreKeySignature,
        @ProtobufMessage.BytesField(index = 8)
        SignalIdentityPublicKey identityKey
) {
    @Override
    public boolean equals(Object o) {
        return o == this || o instanceof SignalPreKeyBundle that && SignalPreKeyBundleSpec.of().equals(this, that);
    }

    @Override
    public int hashCode() {
        return SignalPreKeyBundleSpec.of().hashCode(this);
    }
}
