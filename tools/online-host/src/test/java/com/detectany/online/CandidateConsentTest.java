package com.detectany.online;

import com.detectany.online.OnlineSdk.Tier;
import com.detectany.sources.*;
import com.detectany.protocol.ObservationV4.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLHandshakeException;
import okhttp3.*;
import okio.Buffer;
import org.junit.Test;
import static com.detectany.online.CandidateSession.Outcome.*;
import static org.junit.Assert.*;

public class CandidateConsentTest {
    private final AtomicInteger tickets = new AtomicInteger(), reads = new AtomicInteger(),
        submits = new AtomicInteger(), closes = new AtomicInteger();
    private static final String KEY = "q".repeat(43);
    private static final byte[] MARKER = "scan-fixture-61cb1".getBytes(StandardCharsets.UTF_8);

    private CandidateSession session(ScanConsent review, Tier tier, String mode) {
        var builder = new OkHttpClient.Builder().addInterceptor(chain -> {
            Request request = chain.request();
            assertTrue(request.isHttps());
            assertEquals("shark.pvxhome.com", request.url().host());
            assertEquals("no-store", request.header("Cache-Control"));
            assertEquals("integrity", request.header("X-Purpose"));
            assertEquals("5002", request.header("X-Plan"));
            assertEquals("6", request.header("X-Summary-Version"));
            assertEquals(tier.name(), request.header("X-Scan-Tier"));
            assertEquals(okio.ByteString.of(review.round()).hex(), request.header("X-Round"));
            Response.Builder reply = new Response.Builder().request(request).protocol(Protocol.HTTP_1_1).message("test");
            if (request.url().encodedPath().equals("/v6/tickets")) {
                tickets.incrementAndGet();
                assertNull(request.header("Authorization"));
                assertEquals(0, request.body().contentLength());
                assertNull(request.body().contentType());
                assertTrue(request.body().isOneShot());
                Buffer empty = new Buffer();
                request.body().writeTo(empty);
                assertEquals(0, empty.size());
                assertThrows(IOException.class, () -> request.body().writeTo(empty));
                if (mode.equals("rollbackTicket"))
                    return reply.code(404).body(ResponseBody.create(new byte[0],null)).build();
                if (mode.equals("tls")) throw new SSLHandshakeException("untrusted");
                if (mode.equals("revokeTicket")) review.close();
                return reply.code(mode.equals("redirect") ? 307 : 200).header("Content-Type","text/plain")
                    .header("Content-Length","43").body(ResponseBody.create(KEY.getBytes(StandardCharsets.US_ASCII),null)).build();
            }
            assertEquals("/v6/collections",request.url().encodedPath());
            assertEquals("Bearer " + KEY, request.header("Authorization"));
            assertTrue(request.body().isOneShot());
            if (mode.equals("revokeWrite")) review.close();
            Buffer buf = new Buffer();
            request.body().writeTo(buf);
            submits.incrementAndGet();
            assertThrows(IOException.class, () -> request.body().writeTo(buf));
            assertEquals(SourceFrame.TYPE,request.body().contentType().toString());
            var packet = SourceFrame.INSTANCE.decode(tier.ordinal()+1,review.round(),buf.readByteArray());
            var fields = packet.getFrame().getReadings();
            assertEquals(tier == Tier.L1 ? 0 : 19,packet.getAccess().size());
            assertEquals(State.RESTRICTED,fields.get(Field.PATH).state);
            assertArrayEquals(MARKER,fields.get(Field.PROPERTY).rows.get(0).value());
            if (mode.startsWith("receipt")) {
                String id = okio.ByteString.of(review.round()).hex();
                String decision = mode.equals("receiptNone") ? "NO_DECISION" : "DECIDED";
                String risk = decision.equals("DECIDED") ?
                    ",\"risk\":{\"score\":0,\"conclusive\":false,\"categories\":[]}" : "";
                String proof = tier == Tier.L3 ? ",\"proof\":\"UNAVAILABLE\"" : "";
                int missingProof = tier == Tier.L3 ? 1 : 0;
                String json = "{\"outputVersion\":6,\"plan\":5002,\"tier\":\"" + tier
                    + "\",\"scanId\":\"" + id + "\",\"decision\":\"" + decision
                    + "\",\"policyCoverage\":\"INCOMPLETE\",\"coverage\":{\"planned\":" + fields.size()
                    + ",\"complete\":1,\"partial\":0,\"restricted\":1,\"unavailable\":" + missingProof + ",\"unconfigured\":"
                    + (fields.size()-2-missingProof) + "}" + proof + risk + "}";
                switch (mode) {
                    case "receiptFalseProof": json = json.replace("UNAVAILABLE","VERIFIED"); break;
                    case "receiptWrongId": json = json.replace(id,"invalid"); break;
                    case "receiptV4": json = json.replace("5002","4003"); break;
                    case "receiptV5": json = json.replace("5002","5001"); break;
                    case "receiptOld": json = json.replace("5002","4002"); break;
                    case "receiptVersion": json = json.replace("Version\":6","Version\":3"); break;
                    case "receiptDuplicate": json = json.replace("\"plan\":","\"plan\":5002,\"plan\":"); break;
                    case "receiptTier": json = json.replace("\""+tier+"\"","\"L4\""); break;
                    case "receiptProof": json = tier == Tier.L3 ? json.replace(proof,"")
                        : json.replace(risk,",\"proof\":\"VERIFIED\""+risk); break;
                    case "receiptCounts": json = json.replace("restricted\":1","restricted\":0"); break;
                    case "receiptFalseComplete": json = json.replace("INCOMPLETE","COMPLETE"); break;
                    case "receiptContradiction": json = json.replace("DECIDED","NO_DECISION"); break;
                    case "receiptOversize": json += " ".repeat(1024); break;
                    case "receiptExtra": json = json.replace("\"score\":","\"extra\":0,\"score\":"); break;
                    case "receiptCancel": review.close(); break;
                }
                byte[] data = json.getBytes(StandardCharsets.UTF_8);
                return reply.code(200).header("Content-Type","application/json")
                    .header("Content-Length",Integer.toString(data.length))
                    .body(ResponseBody.create(data,null)).build();
            }
            return reply.code(mode.equals("rollbackSubmit") ? 404 : 204).body(ResponseBody.create(new byte[0],null)).build();
        });
        return new CandidateSession(review,tier,builder);
    }

    private CandidateSession.Open source(ScanConsent review, String mode) {
        return () -> new CandidateSession.Source() {
            @Override public Map<Input,Access> access() {
                Map<Input,Access> states = new EnumMap<>(Input.class);
                for (Input key : Input.values()) states.put(key, Access.UNKNOWN);
                return states;
            }
            @Override public Reading read(Field field) {
                reads.incrementAndGet();
                if (mode.equals("revokeRead")) review.close();
                if (field == Field.PATH) throw new SecurityException("denied");
                if (field == Field.PROPERTY || (mode.equals("key") && field == Field.SIGNING))
                    return new Reading(State.COMPLETE,List.of(new Row("fixture", MARKER)));
                return new Reading(State.UNCONFIGURED,List.of());
            }
            @Override public Reading attest(byte[] challenge) {
                throw new AssertionError("No attestation without declarations");
            }
            @Override public void close() { closes.incrementAndGet(); }
        };
    }

    @Test public void approvalDoesNotTransfer() {
        for (Tier tier : Tier.values()) {
            ScanConsent fresh = ScanConsent.candidate(tier);
            ScanConsent cancelled = ScanConsent.candidate(tier);
            cancelled.approve();
            cancelled.close();
            assertFalse(cancelled.approve());
            for (ScanConsent consent : List.of(fresh,cancelled))
                assertEquals(DECLINED,session(consent,tier,"").run(source(consent,"")));
            assertTrue(fresh.approve());
            Tier other = tier == Tier.L1 ? Tier.L2 : Tier.L1;
            assertEquals(DECLINED,session(fresh,other,"").run(source(fresh,"")));
            assertFalse(Arrays.equals(fresh.round(), cancelled.round()));
            fresh.close();
        }
        assertEquals(0,reads.get()+tickets.get()+submits.get()+closes.get());
    }

    @Test public void noRepeatAndNoPrivateKeySlot() {
        for (Tier tier : Tier.values()) {
            ScanConsent review = ScanConsent.candidate(tier);
            assertTrue(review.approve());
            assertFalse(review.approve());
            assertEquals(ADMITTED,session(review,tier,"").run(source(review,"")));
            assertEquals(DECLINED,session(review,tier,"").run(source(review,"")));
            ScanConsent invalid = ScanConsent.candidate(tier);
            invalid.approve();
            var failure = session(invalid,tier,"").submit(source(invalid,"key"));
            assertEquals(OnlineSdk.Delivery.NOT_SENT,failure.delivery);
            assertEquals(OnlineSdk.Reason.INVALID_FRAME,failure.reason);
            assertNull(failure.result);
        }
        assertEquals(6,tickets.get());
        assertEquals(3,submits.get());
        assertEquals(6,closes.get());
    }

    @Test public void candidateReceiptsBindTheRoundWithoutInventingRisk() {
        for (Tier tier : Tier.values()) {
            for (String mode : List.of("receipt", "receiptNone", "receiptOld","receiptV4","receiptV5", "receiptVersion", "receiptTier",
                    "receiptWrongId", "receiptDuplicate", "receiptProof", "receiptCounts", "receiptFalseComplete",
                    "receiptContradiction", "receiptExtra", "receiptOversize", "receiptCancel", "admissionOnly")) {
                ScanConsent review = ScanConsent.candidate(tier);
                review.approve();
                CandidateSession attempt = session(review,tier,mode);
                var response = attempt.submit(source(review,mode));
                String context = "tier=" + tier + " mode=" + mode + " delivery=" + response.delivery
                    + " reason=" + response.reason + " totalUs=" + response.totalUs;
                if (mode.equals("receipt") || mode.equals("receiptNone")) {
                    assertEquals(context,OnlineSdk.Delivery.ACCEPTED,response.delivery);
                    assertEquals(context,OnlineSdk.Reason.OK,response.reason);
                    assertNotNull(context,response.result);
                    assertEquals(context,6,response.result.outputVersion);
                    assertEquals(context,tier,response.result.tier);
                    assertEquals(context,tier == Tier.L3,response.result.proof != null);
                    if (mode.equals("receiptNone")) assertNull(context,response.result.risk);
                    else {
                        assertNotNull(context,response.result.risk);
                        assertEquals(context,0,response.result.risk.score);
                        assertNull(context,response.result.risk.rating);
                    }
                } else {
                    assertNull(context,response.result);
                    assertEquals(context,OnlineSdk.Delivery.UNKNOWN,response.delivery);
                    assertEquals(context,mode.equals("receiptCancel") ? OnlineSdk.Reason.CANCELLED
                        : OnlineSdk.Reason.INVALID_RESULT,response.reason);
                }
                assertNull(context,attempt.submit(source(review,mode)).result);
            }
        }
        assertEquals(51,submits.get());
        assertEquals(51,tickets.get());
        assertEquals(51,closes.get());
    }

    @Test public void noVerifiedResultWithoutChain() {
        ScanConsent review = ScanConsent.candidate(Tier.L3);
        assertTrue(review.approve());
        var receipt = session(review,Tier.L3,"receiptFalseProof").submit(source(review,""));
        assertNull(receipt.result);
        assertEquals(OnlineSdk.Reason.INVALID_RESULT,receipt.reason);
        assertEquals(1,tickets.get());
        assertEquals(1,submits.get());
        assertEquals(1,closes.get());
    }

    @Test public void rollbackDoesNotRetryChangeTierOrReuseApproval() {
        for (Tier tier : Tier.values()) {
            for (String mode : List.of("rollbackTicket", "rollbackSubmit")) {
                ScanConsent review = ScanConsent.candidate(tier);
                review.approve();
                CandidateSession attempt = session(review,tier,mode);
                int before = reads.get();
                var receipt = attempt.submit(source(review,mode));
                boolean preflight = mode.equals("rollbackTicket");
                assertEquals(preflight ? OnlineSdk.Delivery.NOT_SENT : OnlineSdk.Delivery.REJECTED,receipt.delivery);
                assertEquals(preflight ? OnlineSdk.Reason.TRANSPORT : OnlineSdk.Reason.REJECTED,receipt.reason);
                assertEquals(DECLINED,attempt.run(source(review,mode)));
                assertEquals(DECLINED,session(review,tier,"").run(source(review,"")));
                if (mode.equals("rollbackTicket")) assertEquals(before,reads.get());
                assertFalse(review.active("integrity",tier));
            }
        }
        assertEquals(6,tickets.get());
        assertEquals(3,submits.get());
        assertEquals(3,closes.get());
    }

    @Test public void revocationAndFailuresCloseReaders() {
        for (String mode : List.of("tls","redirect","revokeTicket","revokeRead","revokeWrite")) {
            ScanConsent review = ScanConsent.candidate(Tier.L3);
            review.approve();
            var outcome = session(review,Tier.L3,mode).run(source(review,mode));
            assertEquals(mode,mode.startsWith("revoke") ? CANCELLED : UNKNOWN,outcome);
            if (mode.equals("revokeTicket")) assertEquals(0,reads.get());
            assertFalse(review.active("integrity",Tier.L3));
        }
        assertEquals(5,tickets.get());
        assertEquals(0,submits.get());
        assertEquals(2,closes.get());
    }
}
