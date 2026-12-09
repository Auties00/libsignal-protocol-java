package com.github.auties00.libsignal.protocol;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufBuilderParameter;
import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.exception.ProtobufException;
import com.github.auties00.daedalus.protobuf.io.reader.ProtobufBinaryReader;
import com.github.auties00.daedalus.protobuf.io.writer.ProtobufBinaryWriter;
import com.github.auties00.daedalus.typesystem.annotation.TypeBuilder;
import com.github.auties00.daedalus.typesystem.jdk.support.javax.crypto.SecretKeyMixinSpec;
import com.github.auties00.libsignal.exception.SignalMalformedMessageException;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;

import javax.crypto.spec.SecretKeySpec;

/**
 * The message that shares a sender key with the members of a group.
 *
 * <p>Serialized form: one version byte and the protobuf body ({@code 1: uint32 id}, {@code 2: uint32 iteration},
 * {@code 3: bytes chainKey}, {@code 4: bytes signatureKey}).
 */
@ProtobufMessage
public final class SignalSenderKeyDistributionMessage extends SignalCiphertextMessage {
    private Integer version;

    @ProtobufMessage.Uint32Field(index = 1)
    final Integer id;

    @ProtobufMessage.Uint32Field(index = 2)
    final Integer iteration;

    @ProtobufMessage.BytesField(index = 3)
    @SecretKeyMixinSpec.Parameters(algorithm = "AES")
    final SecretKeySpec chainKey;

    @ProtobufMessage.BytesField(index = 4)
    final SignalIdentityPublicKey signatureKey;

    SignalSenderKeyDistributionMessage(Integer id, Integer iteration, SecretKeySpec chainKey, SignalIdentityPublicKey signatureKey) {
        // Don't set the version, it will be set by ofSerialized
        this.id = id;
        this.iteration = iteration;
        this.chainKey = chainKey;
        this.signatureKey = signatureKey;
    }

    @TypeBuilder(name = "SignalSenderKeyDistributionMessageBuilder")
    SignalSenderKeyDistributionMessage(@ProtobufBuilderParameter.Synthetic Integer version,
                                       @ProtobufBuilderParameter.Field(index = 1) Integer id,
                                       @ProtobufBuilderParameter.Field(index = 2) Integer iteration,
                                       @ProtobufBuilderParameter.Field(index = 3) SecretKeySpec chainKey,
                                       @ProtobufBuilderParameter.Field(index = 4) SignalIdentityPublicKey signatureKey) {
        this.version = version;
        this.id = id;
        this.iteration = iteration;
        this.chainKey = chainKey;
        this.signatureKey = signatureKey;
    }

    public static SignalSenderKeyDistributionMessage ofSerialized(byte[] serialized) {
        try {
            var result = SignalSenderKeyDistributionMessageSpec.of().decodeProtobufBinary(ProtobufBinaryReader.fromBytes(serialized, 1, serialized.length - 1));
            if (result.id == null || result.iteration == null || result.chainKey == null || result.signatureKey == null) {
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
        return SENDER_KEY_DISTRIBUTION_TYPE;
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
            var serialized = new byte[1 + SignalSenderKeyDistributionMessageSpec.of().sizeOfProtobufBinary(this)];
            serialized[0] = (byte) (version << 4 | CURRENT_VERSION);
            SignalSenderKeyDistributionMessageSpec.of().encodeProtobufBinary(this, ProtobufBinaryWriter.toBytes(serialized, 1));
            return serialized;
        } catch (ProtobufException exception) {
            throw new InternalError("Cannot serialize message", exception);
        }
    }

    public Integer id() {
        return id;
    }

    public Integer iteration() {
        return iteration;
    }

    public SecretKeySpec chainKey() {
        return chainKey;
    }

    public SignalIdentityPublicKey signatureKey() {
        return signatureKey;
    }
}
