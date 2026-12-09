package com.github.auties00.libsignal.fingerprint;

import com.github.auties00.libsignal.util.ByteUtils;
import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.model.ProtobufFieldPresence;
import com.github.auties00.daedalus.protobuf.model.ProtobufVersion;

import java.util.Objects;

@ProtobufMessage(version = ProtobufVersion.EDITION_2023)
public final class SignalCombinedFingerprint {
    @ProtobufMessage.Uint32Field(index = 1, fieldPresence = ProtobufFieldPresence.IMPLICIT)
    final int version;

    @ProtobufMessage.MessageField(index = 2)
    final SignalLogicalFingerprint localFingerprint;

    @ProtobufMessage.MessageField(index = 3)
    final SignalLogicalFingerprint remoteFingerprint;

    SignalCombinedFingerprint(int version, SignalLogicalFingerprint localFingerprint, SignalLogicalFingerprint remoteFingerprint) {
        this.version = version;
        this.localFingerprint = localFingerprint;
        this.remoteFingerprint = remoteFingerprint;
    }

    public String toDisplayText() {
        var localFingerprintNumbers = getDisplayStringFor(localFingerprint.content());
        var remoteFingerprintNumbers = getDisplayStringFor(remoteFingerprint.content());
        if (localFingerprintNumbers.compareTo(remoteFingerprintNumbers) <= 0) {
            return localFingerprintNumbers + remoteFingerprintNumbers;
        } else {
            return remoteFingerprintNumbers + localFingerprintNumbers;
        }
    }

    private String getDisplayStringFor(byte[] fingerprint) {
        return getEncodedChunk(fingerprint, 0)
                + getEncodedChunk(fingerprint, 5)
                + getEncodedChunk(fingerprint, 10)
                + getEncodedChunk(fingerprint, 15)
                + getEncodedChunk(fingerprint, 20)
                + getEncodedChunk(fingerprint, 25);
    }

    private String getEncodedChunk(byte[] hash, int offset) {
        long chunk = ByteUtils.readInt40(hash, offset) % 100000;
        return String.format("%05d", chunk);
    }

    public int version() {
        return version;
    }

    public SignalLogicalFingerprint localFingerprint() {
        return localFingerprint;
    }

    public SignalLogicalFingerprint remoteFingerprint() {
        return remoteFingerprint;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof SignalCombinedFingerprint that
                && version == that.version
                && Objects.equals(localFingerprint, that.localFingerprint)
                && Objects.equals(remoteFingerprint, that.remoteFingerprint);
    }

    @Override
    public int hashCode() {
        return Objects.hash(version, localFingerprint, remoteFingerprint);
    }

    @Override
    public String toString() {
        return "SignalCombinedFingerprint[" +
                "version=" + version + ", " +
                "localFingerprint=" + localFingerprint + ", " +
                "remoteFingerprint=" + remoteFingerprint + ']';
    }
}