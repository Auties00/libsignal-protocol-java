package com.github.auties00.libsignal.protocol;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufBuilderParameter;
import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.exception.ProtobufException;
import com.github.auties00.daedalus.protobuf.io.reader.ProtobufBinaryReader;
import com.github.auties00.daedalus.protobuf.io.writer.ProtobufBinaryWriter;
import com.github.auties00.daedalus.typesystem.annotation.TypeBuilder;
import com.github.auties00.libsignal.exception.SignalDecryptException;
import com.github.auties00.libsignal.exception.SignalMalformedMessageException;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * A message of an established session.
 *
 * <p>Serialized form: one version byte, the protobuf body ({@code 1: bytes senderRatchetKey},
 * {@code 2: uint32 counter}, {@code 3: uint32 previousCounter}, {@code 4: bytes ciphertext}) and an 8-byte MAC.
 */
@ProtobufMessage
public final class SignalMessage extends SignalCiphertextMessage {
    private static final int MAC_LENGTH = 8;
    private static final String MAC_ALGORITHM = "HmacSHA256";

    private Integer version;

    @ProtobufMessage.BytesField(index = 1)
    final SignalIdentityPublicKey senderRatchetKey;

    @ProtobufMessage.Uint32Field(index = 2)
    final Integer counter;

    @ProtobufMessage.Uint32Field(index = 3)
    final Integer previousCounter;

    @ProtobufMessage.BytesField(index = 4)
    final byte[] ciphertext;

    private byte[] mac;

    SignalMessage(SignalIdentityPublicKey senderRatchetKey, Integer counter, Integer previousCounter, byte[] ciphertext) {
        // Don't set the version, it will be set by ofSerialized
        this.senderRatchetKey = senderRatchetKey;
        this.counter = counter;
        this.previousCounter = previousCounter;
        this.ciphertext = ciphertext;
        // Don't set the mac, it will be set by ofSerialized
    }

    @TypeBuilder(name = "SignalMessageBuilder")
    SignalMessage(@ProtobufBuilderParameter.Synthetic Mac hmacSha256,
                  @ProtobufBuilderParameter.Synthetic Integer version,
                  @ProtobufBuilderParameter.Field(index = 1) SignalIdentityPublicKey senderRatchetKey,
                  @ProtobufBuilderParameter.Field(index = 2) Integer counter,
                  @ProtobufBuilderParameter.Field(index = 3) Integer previousCounter,
                  @ProtobufBuilderParameter.Field(index = 4) byte[] ciphertext,
                  @ProtobufBuilderParameter.Synthetic SignalIdentityPublicKey localIdentityKey,
                  @ProtobufBuilderParameter.Synthetic SignalIdentityPublicKey remoteIdentityKey,
                  @ProtobufBuilderParameter.Synthetic SecretKeySpec macKey) {
        this.version = version;
        this.senderRatchetKey = senderRatchetKey;
        this.counter = counter;
        this.previousCounter = previousCounter;
        this.ciphertext = ciphertext;
        this.mac = getMac(hmacSha256, macKey, localIdentityKey, remoteIdentityKey);
    }

    public static SignalMessage ofSerialized(byte[] serialized) {
        try {
            var mac = Arrays.copyOfRange(serialized, serialized.length - MAC_LENGTH, serialized.length);
            var result = SignalMessageSpec.of().decodeProtobufBinary(ProtobufBinaryReader.fromBytes(serialized, 1, serialized.length - 1 - MAC_LENGTH));
            if (result.senderRatchetKey == null || result.counter == null || result.ciphertext == null) {
                throw new SignalMalformedMessageException("Incomplete message");
            }
            result.version = Byte.toUnsignedInt(serialized[0]) >> 4;
            result.mac = mac;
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
        return WHISPER_TYPE;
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
        if (mac == null || mac.length != MAC_LENGTH) {
            throw new InternalError();
        }
        try {
            var messageLength = SignalMessageSpec.of().sizeOfProtobufBinary(this);
            var serialized = new byte[1 + messageLength + MAC_LENGTH];
            serialized[0] = (byte) (version << 4 | CURRENT_VERSION);
            SignalMessageSpec.of().encodeProtobufBinary(this, ProtobufBinaryWriter.toBytes(serialized, 1));
            System.arraycopy(mac, 0, serialized, 1 + messageLength, MAC_LENGTH);
            return serialized;
        } catch (ProtobufException exception) {
            throw new InternalError("Cannot serialize message", exception);
        }
    }

    public void verifyMac(Mac hmacSha256, SignalIdentityPublicKey senderIdentityPublicKey, SignalIdentityPublicKey receiverIdentityPublicKey, SecretKeySpec macKey) {
        if(hmacSha256 == null || !MAC_ALGORITHM.equals(hmacSha256.getAlgorithm())) {
            throw new IllegalArgumentException("Invalid hmacSha256 instance");
        }

        if (mac == null || mac.length != MAC_LENGTH) {
            throw new InternalError();
        }

        var theirMac = mac;
        var ourMac = getMac(hmacSha256, macKey, senderIdentityPublicKey, receiverIdentityPublicKey);
        if (!MessageDigest.isEqual(theirMac, ourMac)) {
            throw new SignalDecryptException("Bad Mac!");
        }
    }

    private byte[] getMac(Mac hmacSha256, SecretKeySpec macKey, SignalIdentityPublicKey localIdentityKey, SignalIdentityPublicKey remoteIdentityKey) {
        try {
            var messageLength = SignalMessageSpec.of().sizeOfProtobufBinary(this);
            var macInput = new byte[SignalIdentityPublicKey.lengthWithType() + SignalIdentityPublicKey.lengthWithType() + 1 + messageLength];
            var offset = localIdentityKey.writeEncodedPointWithType(macInput, 0);
            offset = remoteIdentityKey.writeEncodedPointWithType(macInput, offset);
            macInput[offset++] = (byte) (version << 4 | CURRENT_VERSION);
            SignalMessageSpec.of().encodeProtobufBinary(this, ProtobufBinaryWriter.toBytes(macInput, offset));

            hmacSha256.init(macKey);
            var mac = hmacSha256.doFinal(macInput);

            return Arrays.copyOf(mac, MAC_LENGTH);
        } catch (GeneralSecurityException | ProtobufException exception) {
            throw new InternalError("Mac error", exception);
        }
    }

    public SignalIdentityPublicKey senderRatchetKey() {
        return senderRatchetKey;
    }

    public Integer counter() {
        return counter;
    }

    public Integer previousCounter() {
        return previousCounter;
    }

    public byte[] ciphertext() {
        return ciphertext;
    }

    public byte[] signature() {
        return mac;
    }
}
