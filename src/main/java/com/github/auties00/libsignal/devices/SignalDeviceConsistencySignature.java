package com.github.auties00.libsignal.devices;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;

import java.util.Arrays;
import java.util.Objects;

/**
 * A VRF signature of a device consistency commitment and its output.
 *
 * <p>Wire layout: {@code 1: bytes signature}, {@code 2: bytes vrfOutput}.
 *
 * @param signature the VRF signature
 * @param vrfOutput the VRF output
 */
@ProtobufMessage
public record SignalDeviceConsistencySignature(
        @ProtobufMessage.BytesField(index = 1)
        byte[] signature,
        @ProtobufMessage.BytesField(index = 2)
        byte[] vrfOutput
) implements Comparable<SignalDeviceConsistencySignature> {
    public SignalDeviceConsistencySignature {
        Objects.requireNonNull(signature, "signature cannot be null");
        Objects.requireNonNull(vrfOutput, "vrfOutput cannot be null");
    }

    @Override
    public boolean equals(Object o) {
        return o == this || o instanceof SignalDeviceConsistencySignature that && SignalDeviceConsistencySignatureSpec.of().equals(this, that);
    }

    @Override
    public int hashCode() {
        return SignalDeviceConsistencySignatureSpec.of().hashCode(this);
    }

    @Override
    public String toString() {
        return "SignalDeviceConsistencySignature[" +
                "signature=" + Arrays.toString(signature) + ", " +
                "vrfOutput=" + Arrays.toString(vrfOutput) + ']';
    }

    @Override
    public int compareTo(SignalDeviceConsistencySignature that) {
        if (that == null) {
            return 1;
        }

        for (int i = 0, j = 0; i < vrfOutput.length && j < that.vrfOutput.length; i++, j++) {
            var leftItem = (vrfOutput[i] & 0xff);
            var rightItem = (that.vrfOutput[j] & 0xff);
            if (leftItem != rightItem) {
                return leftItem - rightItem;
            }
        }

        return vrfOutput.length - that.vrfOutput.length;
    }
}
