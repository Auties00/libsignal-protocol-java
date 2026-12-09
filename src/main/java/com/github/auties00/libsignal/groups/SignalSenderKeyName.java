package com.github.auties00.libsignal.groups;

import com.github.auties00.libsignal.SignalProtocolAddress;
import com.github.auties00.daedalus.typesystem.annotation.TypeDeserializer;
import com.github.auties00.daedalus.typesystem.annotation.TypeSerializer;

public record SignalSenderKeyName(String groupId, SignalProtocolAddress sender) {
    @TypeDeserializer
    public static SignalSenderKeyName of(String serialized) {
        var split = serialized.split("::", 3);
        var groupJid = split[0];
        var address = new SignalProtocolAddress(split[1], Integer.parseUnsignedInt(split[2]));
        return new SignalSenderKeyName(groupJid, address);
    }

    @TypeSerializer
    @Override
    public String toString() {
        return "%s::%s::%s".formatted(groupId, sender.name(), sender.id());
    }
}
