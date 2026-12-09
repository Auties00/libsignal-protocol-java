package com.github.auties00.libsignal.protocol;

import com.github.auties00.curve25519.Curve25519;
import com.github.auties00.daedalus.protobuf.annotation.ProtobufBuilderParameter;
import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.exception.ProtobufException;
import com.github.auties00.daedalus.typesystem.annotation.TypeBuilder;
import com.github.auties00.libsignal.devices.SignalDeviceConsistencyCommitment;
import com.github.auties00.libsignal.devices.SignalDeviceConsistencySignature;
import com.github.auties00.libsignal.exception.SignalInvalidSignatureException;
import com.github.auties00.libsignal.exception.SignalMalformedMessageException;
import com.github.auties00.libsignal.key.SignalIdentityKeyPair;

import java.security.SignatureException;
import java.util.Objects;

/**
 * The message a device sends to prove which devices it considers part of an account.
 *
 * <p>Serialized form: the protobuf body {@code 1: uint32 generation}, {@code 2: bytes signature}.
 */
@ProtobufMessage
public final class SignalDeviceConsistencyMessage extends SignalPlaintextMessage {
    @ProtobufMessage.Uint32Field(index = 1)
    final Integer generation;

    @ProtobufMessage.BytesField(index = 2)
    final byte[] signature;

    private SignalDeviceConsistencySignature signatureMessage;

    SignalDeviceConsistencyMessage(Integer generation, byte[] signature) {
        this.generation = generation;
        this.signature = Objects.requireNonNull(signature, "signature cannot be null");
        // Don't set signatureMessage, it will be set by ofSerialized
    }

    @TypeBuilder(name = "SignalDeviceConsistencyMessageBuilder")
    SignalDeviceConsistencyMessage(@ProtobufBuilderParameter.Synthetic SignalDeviceConsistencyCommitment commitment,
                                   @ProtobufBuilderParameter.Synthetic SignalIdentityKeyPair identityKeyPair) {
        try {
            var signatureBytes = Curve25519.signVrf(identityKeyPair.privateKey().toEncodedPoint(), commitment.toSerialized());
            var vrfOutputBytes = Curve25519.verifyVrfSignature(identityKeyPair.publicKey().toEncodedPoint(), commitment.toSerialized(), signatureBytes);
            this.generation = commitment.generation();
            this.signature = signatureBytes;
            this.signatureMessage = new SignalDeviceConsistencySignature(signatureBytes, vrfOutputBytes);
        }catch (SignatureException e) {
            throw new InternalError(e);
        }
    }

    public static SignalDeviceConsistencyMessage ofSerialized(byte[] serialized, SignalDeviceConsistencyCommitment commitment, SignalIdentityKeyPair identityKey) {
        SignalDeviceConsistencyMessage message;
        try {
            message = SignalDeviceConsistencyMessageSpec.of().decodeProtobufBinary(serialized);
            if (message == null || message.generation == null) {
                throw new SignalMalformedMessageException("Incomplete message");
            }
        } catch (SignalMalformedMessageException exception) {
            throw exception;
        } catch (ProtobufException | RuntimeException exception) {
            throw new SignalMalformedMessageException(exception);
        }
        try {
            var vrfOutputBytes = Curve25519.verifyVrfSignature(identityKey.publicKey().toEncodedPoint(), commitment.toSerialized(), message.signature);
            message.signatureMessage = new SignalDeviceConsistencySignature(message.signature, vrfOutputBytes);
            message.serialized = serialized;
            return message;
        } catch (SignatureException exception) {
            throw new SignalInvalidSignatureException(exception);
        }
    }

    @Override
    byte[] serialize() {
        try {
            return SignalDeviceConsistencyMessageSpec.of().encodeProtobufBinary(this);
        } catch (ProtobufException exception) {
            throw new InternalError("Cannot serialize message", exception);
        }
    }

    public int generation() {
        return generation;
    }

    public SignalDeviceConsistencySignature signature() {
        if (signatureMessage == null) {
            throw new InternalError();
        }
        return signatureMessage;
    }
}
