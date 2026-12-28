package com.detectany.engine;

import com.detectany.evaluation.OnlineEvaluation;
import com.detectany.fixture.OnlineProfile;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.util.*;

/** Load the installed Shark classes first, then the synthetic helper from this test. */
public final class Reference {
    public static List<String> original(Path lib, byte[] frame, String policy) throws Exception {
        var urls = new ArrayList<java.net.URL>();
        try (var jars = java.nio.file.Files.newDirectoryStream(lib, "*.jar")) {
            for (var jar : jars) urls.add(jar.toUri().toURL());
        }
        urls.add(Reference.class.getProtectionDomain().getCodeSource().getLocation());
        try (var loader = new URLClassLoader(urls.toArray(java.net.URL[]::new),
                                           ClassLoader.getPlatformClassLoader())) {
            var type = loader.loadClass(Reference.class.getName());
            Object value = type.getMethod("run", byte[].class, String.class).invoke(null, frame, policy);
            if (!(value instanceof List<?> fields) || fields.size() != 2) throw new AssertionError();
            return List.of((String)fields.get(0), (String)fields.get(1));
        }
    }

    public static List<String> run(byte[] frame, String policy) {
        if (!OnlineEvaluation.class.getProtectionDomain().getCodeSource().getLocation().getPath().endsWith(".jar")
            || !Scoring.class.getProtectionDomain().getCodeSource().getLocation().getPath().endsWith(".jar"))
            throw new AssertionError();
        var calls = new ArrayList<CollectionResultV1>();
        try (var host = new OnlineEvaluation(OnlineProfile.create(), OnlineDecision.Policy.valueOf(policy), calls::add)) {
            var out = host.evaluate(frame);
            if (!calls.equals(List.of(out))) throw new AssertionError();
            return List.of(out.toJson(), out.clientSummaryJson(2));
        }
    }
}
