package com.detectany.schema;

import com.google.protobuf.DescriptorProtos.*;
import org.junit.Test;

import java.nio.file.*;
import java.io.IOException;
import java.util.*;

import static org.junit.Assert.*;

public class ContractTest {
    private static List<String> entries(String name) throws IOException {
        return Files.readAllLines(Path.of(System.getProperty("policies"), "detectany", "v1." + name))
            .stream().filter(line -> !line.startsWith("#") && !line.isBlank()).toList();
    }

    private static FileDescriptorProto descriptor(String name) throws IOException {
        byte[] bytes = Files.readAllBytes(Path.of(System.getProperty("descriptor")));
        return FileDescriptorSet.parseFrom(bytes).getFileList().stream()
            .filter(file -> file.getName().equals(name)).findFirst().orElseThrow();
    }

    private static FileDescriptorProto descriptor() throws IOException {
        return descriptor("contract.proto");
    }

    static void registry(List<String> rows) {
        Set<String> names = new HashSet<>(), numbers = new HashSet<>();
        for (String row : rows) {
            String[] p = row.split(" ");
            assertEquals(3, p.length);
            assertTrue(Integer.parseInt(p[1]) > 0);
            assertTrue(names.add(p[0] + ":" + p[2]));
            assertTrue(numbers.add(p[0] + ":" + p[1]));
        }
    }

    static void verify(FileDescriptorProto file, List<String> rows) {
        assertEquals("detectany.protocol.v1", file.getPackage());
        verifyFields(file, rows);
    }

    @Test public void isolatedPlatformLedger() throws IOException {
        var file = descriptor("platform_trial.proto");
        assertEquals("detectany.protocol.platformtrial", file.getPackage());
        var path = Path.of(System.getProperty("policies"), "detectany", "platform-trial.fields");
        verifyFields(file, Files.readAllLines(path));
    }

    @Test public void isolatedRuntimeLedger() throws IOException {
        var file = descriptor("runtime_trial.proto");
        assertEquals("detectany.protocol.runtimetrial", file.getPackage());
        var path = Path.of(System.getProperty("policies"), "detectany", "runtime-trial.fields");
        verifyFields(file, Files.readAllLines(path));
    }

    @Test public void isolatedMemoryLedger() throws IOException {
        var file = descriptor("memory_trial.proto");
        assertEquals("detectany.protocol.memorytrial", file.getPackage());
        var path = Path.of(System.getProperty("policies"), "detectany", "memory-trial.fields");
        verifyFields(file, Files.readAllLines(path));
    }

    @Test public void noPrivateSamplesInPublicDescriptor() throws IOException {
        assertTrue(descriptor("platform_trial.proto").getMessageTypeList().stream()
            .noneMatch(type -> type.getName().startsWith("Synthetic")));
        assertFalse(Files.exists(Path.of(System.getProperty("policies"), "detectany", "app-trial.fields")));
    }

    @Test public void isolatedEndpointLedger() throws IOException {
        var file = descriptor("endpoint_trial.proto");
        assertEquals("detectany.protocol.endpointtrial", file.getPackage());
        var path = Path.of(System.getProperty("policies"), "detectany", "endpoint-trial.fields");
        verifyFields(file, Files.readAllLines(path));
    }

    @Test public void isolatedMountLedger() throws IOException {
        var file = descriptor("mount_trial.proto");
        assertEquals("detectany.protocol.mounttrial", file.getPackage());
        var path = Path.of(System.getProperty("policies"), "detectany", "mount-trial.fields");
        verifyFields(file, Files.readAllLines(path));
    }

    private static void verifyFields(FileDescriptorProto file, List<String> rows) {
        Map<String, String[]> fields = new HashMap<>();
        Map<String, List<String>> enums = new HashMap<>();
        for (String line : rows) {
            String[] p = line.split(" ");
            if (p[0].equals("enum")) {
                assertNull(enums.put(p[1], Arrays.asList(p).subList(2, p.length)));
                continue;
            }
            assertEquals(9, p.length);
            assertNull(fields.put(p[0] + "." + p[1], p));
            assertTrue(Set.of("binding", "public", "coverage", "observation").contains(p[8]));
            assertTrue(Set.of("!", "?", "*").contains(p[4]));
            int count = Integer.parseInt(p[5]);
            assertTrue(count > 0 && count <= (p[4].equals("*") ? 64 : 1));
            long min = Long.parseLong(p[6]), max = Long.parseLong(p[7]);
            assertTrue(min >= 0 && max >= min && max > 0 && max <= 9007199254740991L);
            if (enums.containsKey(p[3])) {
                assertEquals(1, min);
                assertEquals(enums.get(p[3]).size() - 1, max);
            }
        }
        for (EnumDescriptorProto e : file.getEnumTypeList()) {
            List<String> ids = enums.remove(e.getName());
            assertNotNull(ids);
            assertEquals(ids.size(), e.getValueCount());
            for (int i = 0; i < ids.size(); i++) {
                assertEquals(i, e.getValue(i).getNumber());
                assertEquals(ids.get(i), e.getValue(i).getName());
            }
        }
        assertTrue(enums.isEmpty());
        for (DescriptorProto m : file.getMessageTypeList()) {
            assertEquals(0, m.getNestedTypeCount());
            for (FieldDescriptorProto f : m.getFieldList()) {
                String key = m.getName() + "." + f.getNumber();
                String[] p = fields.remove(key);
                assertNotNull("Unclassified field " + key, p);
                assertEquals(p[2], f.getName());
                String type = f.hasTypeName() ? f.getTypeName().substring(f.getTypeName().lastIndexOf('.') + 1)
                    : f.getType().name().substring(5).toLowerCase(Locale.ROOT);
                assertEquals(p[3], type);
                assertEquals(p[4].equals("*"), f.getLabel() == FieldDescriptorProto.Label.LABEL_REPEATED);
                if (!p[4].equals("*")) assertTrue(f.getProto3Optional());
            }
            // Retiring an entry requires both the old name and number to remain reserved.
            for (String[] p : new ArrayList<>(fields.values())) {
                if (!p[0].equals(m.getName())) continue;
                int id = Integer.parseInt(p[1]);
                assertTrue(m.getReservedNameList().contains(p[2]));
                assertTrue(m.getReservedRangeList().stream().anyMatch(r -> r.getStart() <= id && id < r.getEnd()));
                fields.remove(p[0] + "." + p[1]);
            }
        }
        assertTrue(fields.isEmpty());
    }

    @Test public void ledgerAndRegistry() throws IOException {
        verify(descriptor(), entries("fields"));
        registry(entries("registry"));
        for (String conflict : List.of("collector 1 other", "schema 3 PathBatch")) {
            List<String> invalid = new ArrayList<>(entries("registry"));
            invalid.add(conflict);
            assertThrows(AssertionError.class, () -> registry(invalid));
        }
    }

    @Test public void removalAndReuse() throws IOException {
        var file = descriptor().toBuilder();
        var msg = file.getMessageTypeBuilder(0);
        var old = msg.getField(0);
        var fields = entries("fields");
        msg.removeField(0);
        assertThrows(AssertionError.class, () -> verify(file.build(), fields));
        msg.addReservedRangeBuilder().setStart(1).setEnd(2);
        assertThrows(AssertionError.class, () -> verify(file.build(), fields));
        msg.addReservedName(old.getName());
        verify(file.build(), fields);
        msg.clearReservedRange().clearReservedName().addField(old.toBuilder().setName("reused"));
        assertThrows(AssertionError.class, () -> verify(file.build(), fields));
    }

    @Test public void missingPolicyOrInvalidBounds() throws IOException {
        var file = descriptor();
        var fields = entries("fields");
        assertThrows(AssertionError.class, () -> verify(file, fields.subList(0, fields.size()-1)));
        for (String bad : List.of("* 0", "* 65", "? 2", "! 0")) {
            var rows = fields.stream().map(s -> s.replace("! 1 1 2147483647", bad + " 1 2147483647")).toList();
            assertThrows(AssertionError.class, () -> verify(file, rows));
        }
    }
}
