package com.github.auties00.libsignal.protocol;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufBuilderParameter;
import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.exception.ProtobufException;
import com.github.auties00.daedalus.protobuf.io.reader.ProtobufBinaryReader;
import com.github.auties00.daedalus.protobuf.io.writer.ProtobufBinaryWriter;
import com.github.auties00.daedalus.typesystem.annotation.TypeBuilder;
import com.github.auties00.libsignal.exception.SignalMalformedMessageException;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;

import java.util.OptionalInt;

/**
 * The first message of a session, carrying the pre-keys it was established with.
 *
 * <p>Serialized form: one version byte and the protobuf body ({@code 1: uint32 preKeyId}, {@code 2: bytes baseKey},
 * {@code 3: bytes identityKey}, {@code 4: bytes serializedSignalMessage}, {@code 5: uint32 registrationId},
 * {@code 6: uint32 signedPreKeyId}).
 */
@ProtobufMessage
public final class SignalPreKeyMessage extends SignalCiphertextMessage {
    private Integer version;

    @ProtobufMessage.Uint32Field(index = 1)
    final Integer preKeyId;

    @ProtobufMessage.BytesField(index = 2)
    final SignalIdentityPublicKey baseKey;

    @ProtobufMessage.BytesField(index = 3)
    final SignalIdentityPublicKey identityKey;

    @ProtobufMessage.BytesField(index = 4)
    final byte[] serializedSignalMessage;

    @ProtobufMessage.Uint32Field(index = 5)
    final Integer registrationId;

    @ProtobufMessage.Uint32Field(index = 6)
    final Integer signedPreKeyId;

    SignalPreKeyMessage(Integer preKeyId, SignalIdentityPublicKey baseKey, SignalIdentityPublicKey identityKey, byte[] serializedSignalMessage, Integer registrationId, Integer signedPreKeyId) {
        // Don't set the version, it will be set by ofSerialized
        this.preKeyId = preKeyId;
        this.baseKey = baseKey;
        this.identityKey = identityKey;
        this.serializedSignalMessage = serializedSignalMessage;
        this.registrationId = registrationId;
        this.signedPreKeyId = signedPreKeyId;
    }

    @TypeBuilder(name = "SignalPreKeyMessageBuilder")
    SignalPreKeyMessage(@ProtobufBuilderParameter.Synthetic Integer version,
                        @ProtobufBuilderParameter.Field(index = 1) Integer preKeyId,
                        @ProtobufBuilderParameter.Field(index = 2) SignalIdentityPublicKey baseKey,
                        @ProtobufBuilderParameter.Field(index = 3) SignalIdentityPublicKey identityKey,
                        @ProtobufBuilderParameter.Field(index = 4) byte[] serializedSignalMessage,
                        @ProtobufBuilderParameter.Field(index = 5) Integer registrationId,
                        @ProtobufBuilderParameter.Field(index = 6) Integer signedPreKeyId) {
        this.version = version;
        this.preKeyId = preKeyId;
        this.baseKey = baseKey;
        this.identityKey = identityKey;
        this.serializedSignalMessage = serializedSignalMessage;
        this.registrationId = registrationId;
        this.signedPreKeyId = signedPreKeyId;
    }

    public static SignalPreKeyMessage ofSerialized(byte[] serialized) {
        try {
            var result = SignalPreKeyMessageSpec.of().decodeProtobufBinary(ProtobufBinaryReader.fromBytes(serialized, 1, serialized.length - 1));
            if (result.baseKey == null || result.identityKey == null || result.serializedSignalMessage == null || result.signedPreKeyId == null) {
                throw new SignalMalformedMessageException("Incomplete message");
            }
            result.version = Byte.toUnsignedInt(serialized[0]) >> 4;
            result.serialized = serialized;
            return result;
        } catch (SignalMalformedMessageException exception) {
            throw exception;
        } catch (ProtobufException | RuntimeException exception) {
            throw new SignalMalformedMessageException(exception);
        }
    }

    @Override
    public int type() {
        return PRE_KEY_TYPE;
    }

    @Override
    public int version() {
        if (version == null) {
            throw new InternalError();
        }

        return version;
    }

    @Override
    byte[] serialize() {
        if (version == null) {
            throw new InternalError();
        }
        try {
            var serialized = new byte[1 + SignalPreKeyMessageSpec.of().sizeOfProtobufBinary(this)];
            serialized[0] = (byte) (version << 4 | CURRENT_VERSION);
            SignalPreKeyMessageSpec.of().encodeProtobufBinary(this, ProtobufBinaryWriter.toBytes(serialized, 1));
            return serialized;
        } catch (ProtobufException exception) {
            throw new InternalError("Cannot serialize message", exception);
        }
    }

    public SignalMessage signalMessage() {
        return SignalMessage.ofSerialized(serializedSignalMessage);
    }

    public OptionalInt preKeyId() {
        return preKeyId == null ? OptionalInt.empty() : OptionalInt.of(preKeyId);
    }

    public SignalIdentityPublicKey baseKey() {
        return baseKey;
    }

    public SignalIdentityPublicKey identityKey() {
        return identityKey;
    }

    public Integer registrationId() {
        return registrationId;
    }

    public Integer signedPreKeyId() {
        return signedPreKeyId;
    }
}
