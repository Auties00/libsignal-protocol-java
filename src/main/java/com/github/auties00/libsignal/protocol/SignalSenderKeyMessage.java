package com.github.auties00.libsignal.protocol;

import com.github.auties00.curve25519.Curve25519;
import com.github.auties00.daedalus.protobuf.annotation.ProtobufBuilderParameter;
import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.exception.ProtobufException;
import com.github.auties00.daedalus.protobuf.io.reader.ProtobufBinaryReader;
import com.github.auties00.daedalus.protobuf.io.writer.ProtobufBinaryWriter;
import com.github.auties00.daedalus.typesystem.annotation.TypeBuilder;
import com.github.auties00.libsignal.exception.SignalMalformedMessageException;
import com.github.auties00.libsignal.key.SignalIdentityPrivateKey;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;

import java.util.Arrays;

/**
 * A group message encrypted with a sender key.
 *
 * <p>Serialized form: one version byte, the protobuf body ({@code 1: uint32 id}, {@code 2: uint32 iteration},
 * {@code 3: bytes cipherText}) and a 64-byte signature.
 */
@ProtobufMessage
public final class SignalSenderKeyMessage extends SignalCiphertextMessage {
    private static final int SIGNATURE_LENGTH = 64;

    private Integer version;

    @ProtobufMessage.Uint32Field(index = 1)
    final Integer id;

    @ProtobufMessage.Uint32Field(index = 2)
    final Integer iteration;

    @ProtobufMessage.BytesField(index = 3)
    final byte[] cipherText;

    private byte[] signature;

    SignalSenderKeyMessage(Integer id, Integer iteration, byte[] cipherText) {
        // Don't set the version, it will be set by ofSerialized
        this.id = id;
        this.iteration = iteration;
        this.cipherText = cipherText;
    }

    @TypeBuilder(name = "SignalSenderKeyMessageBuilder")
    SignalSenderKeyMessage(@ProtobufBuilderParameter.Synthetic Integer version,
                           @ProtobufBuilderParameter.Field(index = 1) Integer id,
                           @ProtobufBuilderParameter.Field(index = 2) Integer iteration,
                           @ProtobufBuilderParameter.Field(index = 3) byte[] cipherText,
                           @ProtobufBuilderParameter.Synthetic SignalIdentityPrivateKey signaturePrivateKey) {
        this.version = version;
        this.id = id;
        this.iteration = iteration;
        this.cipherText = cipherText;
        try {
            var messageLength = SignalSenderKeyMessageSpec.of().sizeOfProtobufBinary(this);
            var serialized = new byte[1 + messageLength];
            serialized[0] = (byte) (version << 4 | CURRENT_VERSION);
            SignalSenderKeyMessageSpec.of().encodeProtobufBinary(this, ProtobufBinaryWriter.toBytes(serialized, 1));
            this.signature = Curve25519.sign(signaturePrivateKey.toEncodedPoint(), serialized);
        } catch (ProtobufException exception) {
            throw new InternalError("Cannot serialize message", exception);
        }
    }

    public static SignalSenderKeyMessage ofSerialized(byte[] serialized) {
        try {
            var signature = Arrays.copyOfRange(serialized, serialized.length - SIGNATURE_LENGTH, serialized.length);
            var result = SignalSenderKeyMessageSpec.of().decodeProtobufBinary(ProtobufBinaryReader.fromBytes(serialized, 1, serialized.length - 1 - SIGNATURE_LENGTH));
            if (result.id == null || result.iteration == null || result.cipherText == null) {
                throw new SignalMalformedMessageException("Incomplete message");
            }
            result.version = Byte.toUnsignedInt(serialized[0]) >> 4;
            result.signature = signature;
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
        return SENDER_KEY_TYPE;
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
        if (signature == null || signature.length != SIGNATURE_LENGTH) {
            throw new InternalError();
        }
        try {
            var messageLength = SignalSenderKeyMessageSpec.of().sizeOfProtobufBinary(this);
            var serialized = new byte[1 + messageLength + SIGNATURE_LENGTH];
            serialized[0] = (byte) (version << 4 | CURRENT_VERSION);
            SignalSenderKeyMessageSpec.of().encodeProtobufBinary(this, ProtobufBinaryWriter.toBytes(serialized, 1));
            System.arraycopy(signature, 0, serialized, 1 + messageLength, signature.length);
            return serialized;
        } catch (ProtobufException exception) {
            throw new InternalError("Cannot serialize message", exception);
        }
    }

    public boolean verifySignature(SignalIdentityPublicKey key) {
        var serialized = toSerialized();
        return Curve25519.verifySignature(key.toEncodedPoint(), 0, serialized, 0, serialized.length - SIGNATURE_LENGTH, signature, 0);
    }

    public Integer id() {
        return id;
    }

    public Integer iteration() {
        return iteration;
    }

    public byte[] cipherText() {
        return cipherText;
    }
}
