package com.github.auties00.libsignal.test.compat;

import com.github.auties00.libsignal.SignalProtocolAddress;
import com.github.auties00.libsignal.SignalSessionCipher;
import com.github.auties00.libsignal.groups.SignalGroupCipher;
import com.github.auties00.libsignal.groups.SignalSenderKeyName;
import com.github.auties00.libsignal.groups.state.SignalSenderKeyRecordSpec;
import com.github.auties00.libsignal.key.SignalIdentityKeyPairSpec;
import com.github.auties00.libsignal.key.SignalSignedKeyPairSpec;
import com.github.auties00.libsignal.protocol.SignalMessage;
import com.github.auties00.libsignal.state.SignalSessionRecordSpec;
import com.github.auties00.libsignal.test.InMemorySignalProtocolStore;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

// The fixtures were written by libsignal 0.0.5 (ModernProtobuf) after Alice and Bob exchanged a pre-key message, a
// reply and one group message, so they pin the wire layout of the persisted records across the Daedalus port.
public class WireCompatibilityTest {
    private static final String ALICE_IDENTITY = "0a21056b0bdcd34c044c76b3a75e276152be5ecaa1566f4883ee39c805fe098b7dd6741220c04cefa32c754addc56661e350a4e08ef66f4497f58b0bd666b31a5eb26f2478";
    private static final String BOB_IDENTITY = "0a2105b68d9bc8ac99a07ba9c42a8019ae59c1956162ac8dd4255a2223914f42c5cc02122040571016168e0ebdda6ced742eca4ca775b39b007bce07dff41f5d6ad1c57671";
    private static final String ALICE_SESSION_WITH_BOB = "0a9b0308031221056b0bdcd34c044c76b3a75e276152be5ecaa1566f4883ee39c805fe098b7dd6741a2105b68d9bc8ac99a07ba9c42a8019ae59c1956162ac8dd4255a2223914f42c5cc02222105c96a92280598e025f8bd3ea050b855650c95a313ce7540d703f5756372e491862800326b0a21050cc79928f8002bf955521d84c1b58c8f14250aab0f47453de21b967850c39c421220b8291a2e2d2e069b695f0053eb47e1aa92a3328b455a0b29e09e7716ca98d455222408001220e1f12f31663c8ef7c6f13b44e2bc7b9f3603787f797527d0f2bc39a85b81e1383a490a210560356ae4521dec950d257faa436418eea125da228a69e3d754b5f2b7cf317c3b222408001220baead02dd11800dd31117e7280ad450415d887d1351253caaef42eda8bce0ab23a490a2105880afeebbad2eaa26bd3b1e78f081dc51adc6c606ea9a4089d992c06a386151d2224080112204a99c5a42a37176791677f99a866fca7d41cbdee0f7b4fde4d67372a06344f5750ae1158d70860006a2105a72e3ea69c51c7837a4bd74c4c4c792b7c4da1fe59c50f38cc25fd42e9d5c216";
    private static final String BOB_SESSION_WITH_ALICE = "0ad0020803122105b68d9bc8ac99a07ba9c42a8019ae59c1956162ac8dd4255a2223914f42c5cc021a21056b0bdcd34c044c76b3a75e276152be5ecaa1566f4883ee39c805fe098b7dd674222105408da04955021ad1e96c17d646b141eafd7d866b3e2990de3018b9479f740f1c2800326b0a2105880afeebbad2eaa26bd3b1e78f081dc51adc6c606ea9a4089d992c06a386151d1220202b0acd264a30d7fb170e9e8d284762c8c0de606244e57917603be0cf73a84f2224080112204a99c5a42a37176791677f99a866fca7d41cbdee0f7b4fde4d67372a06344f573a490a2105ddf52ac4c2e7440c0fc6eb5168fdc84bd7f2f124e01039401fab16eb8762a10b222408011220c23f5a2aef2a9dae8eafba4d89d9677341e1193d86ad0a5f97b6a9589413427950d70858ae1160006a2105a72e3ea69c51c7837a4bd74c4c4c792b7c4da1fe59c50f38cc25fd42e9d5c216";
    private static final String ALICE_SENDER_KEY = "0a7308cbd2d1c8011224080112209e7911d1c27792faa86e5233e0d4dfea5e3033e4017907d9d55de1a1792847f81a450a2105db31a46a86e16790210c65a8f0b097b62b1d3818cbdf7ceea3a53fc0f572d6211220e8a89f54e931f7b85b0a2af1f835c2388def827fba7c982e9fe7c38d62ad7849";
    private static final String BOB_SENDER_KEY = "0a5108cbd2d1c8011224080112209e7911d1c27792faa86e5233e0d4dfea5e3033e4017907d9d55de1a1792847f81a230a2105db31a46a86e16790210c65a8f0b097b62b1d3818cbdf7ceea3a53fc0f572d621";
    private static final String BOB_SIGNED_PRE_KEY = "080912450a210560356ae4521dec950d257faa436418eea125da228a69e3d754b5f2b7cf317c3b122020ab8d7ca72c7b1a8acec55decb16686cb75895d3395c74348e2eb3e0ad227781a40b60c43420d3bf67f8b8c812707be5de4d0ecf7be0f87a56c81094deb68a7af6f512239873fa7e019f92c258bffeed0fdebee8d4369eb7f21b85b8b5699929f04";

    private static final SignalProtocolAddress ALICE = new SignalProtocolAddress("alice", 1);
    private static final SignalProtocolAddress BOB = new SignalProtocolAddress("bob", 1);
    private static final SignalSenderKeyName GROUP = new SignalSenderKeyName("group@g.us", ALICE);

    @Test
    public void testRecordsWrittenByPreviousReleaseKeepWorking() throws Exception {
        var alice = new InMemorySignalProtocolStore(1111, SignalIdentityKeyPairSpec.of().decodeProtobufBinary(bytes(ALICE_IDENTITY)));
        var bob = new InMemorySignalProtocolStore(2222, SignalIdentityKeyPairSpec.of().decodeProtobufBinary(bytes(BOB_IDENTITY)));
        alice.addSession(BOB, SignalSessionRecordSpec.of().decodeProtobufBinary(bytes(ALICE_SESSION_WITH_BOB)));
        bob.addSession(ALICE, SignalSessionRecordSpec.of().decodeProtobufBinary(bytes(BOB_SESSION_WITH_ALICE)));
        alice.addSenderKey(GROUP, SignalSenderKeyRecordSpec.of().decodeProtobufBinary(bytes(ALICE_SENDER_KEY)));
        bob.addSenderKey(GROUP, SignalSenderKeyRecordSpec.of().decodeProtobufBinary(bytes(BOB_SENDER_KEY)));

        assertEquals(3, alice.findSessionByAddress(BOB).orElseThrow().sessionState().sessionVersion());
        assertEquals(alice.identityKeyPair().publicKey(), alice.findSessionByAddress(BOB).orElseThrow().sessionState().localIdentityPublic());
        assertEquals(bob.identityKeyPair().publicKey(), alice.findSessionByAddress(BOB).orElseThrow().sessionState().remoteIdentityPublic());

        for (var i = 0; i < 3; i++) {
            assertExchange(alice, BOB, bob, ALICE, "from alice " + i);
            assertExchange(bob, ALICE, alice, BOB, "from bob " + i);
        }

        var message = new SignalGroupCipher(alice).encrypt(GROUP, "group".getBytes(StandardCharsets.UTF_8));
        assertArrayEquals("group".getBytes(StandardCharsets.UTF_8), new SignalGroupCipher(bob).decrypt(GROUP, message.toSerialized()));
    }

    @Test
    public void testRecordsRoundTrip() throws Exception {
        assertArrayEquals(bytes(ALICE_IDENTITY), SignalIdentityKeyPairSpec.of().encodeProtobufBinary(SignalIdentityKeyPairSpec.of().decodeProtobufBinary(bytes(ALICE_IDENTITY))));
        assertArrayEquals(bytes(BOB_SIGNED_PRE_KEY), SignalSignedKeyPairSpec.of().encodeProtobufBinary(SignalSignedKeyPairSpec.of().decodeProtobufBinary(bytes(BOB_SIGNED_PRE_KEY))));
        assertArrayEquals(bytes(BOB_SENDER_KEY), SignalSenderKeyRecordSpec.of().encodeProtobufBinary(SignalSenderKeyRecordSpec.of().decodeProtobufBinary(bytes(BOB_SENDER_KEY))));
        var session = SignalSessionRecordSpec.of().decodeProtobufBinary(bytes(ALICE_SESSION_WITH_BOB));
        assertEquals(session, SignalSessionRecordSpec.of().decodeProtobufBinary(SignalSessionRecordSpec.of().encodeProtobufBinary(session)));
    }

    private static void assertExchange(InMemorySignalProtocolStore from, SignalProtocolAddress to, InMemorySignalProtocolStore receiver, SignalProtocolAddress sender, String text) {
        var ciphertext = new SignalSessionCipher(from).encrypt(to, text.getBytes(StandardCharsets.UTF_8));
        var plaintext = new SignalSessionCipher(receiver).decrypt(sender, SignalMessage.ofSerialized(ciphertext.toSerialized()));
        assertEquals(text, new String(plaintext, StandardCharsets.UTF_8));
    }

    private static byte[] bytes(String hex) {
        return HexFormat.of().parseHex(hex);
    }
}
