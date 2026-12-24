import com.sun.jdi.Bootstrap;
import com.sun.jdi.Location;
import com.sun.jdi.ReferenceType;
import com.sun.jdi.VirtualMachine;
import com.sun.jdi.connect.AttachingConnector;
import com.sun.jdi.event.BreakpointEvent;
import com.sun.jdi.event.EventSet;
import com.sun.jdi.request.BreakpointRequest;
import com.sun.jdi.request.EventRequest;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.List;

/** Host side of DebuggerWindowTest. Only a breakpoint in the library test process. */
public final class ManagedBreakpoint {
    private static final String PACKAGE = "com.detectany.collectors.screenshare.";

    private static ReferenceType loaded(VirtualMachine vm, String name) {
        List<ReferenceType> types = vm.classesByName(PACKAGE + name);
        if (types.size() != 1 || !types.get(0).isPrepared()) {
            throw new IllegalStateException("Missing isolated test class");
        }
        return types.get(0);
    }

    private static void sample(VirtualMachine vm, BreakpointRequest point) throws Exception {
        while (true) {
            EventSet events = vm.eventQueue().remove(10000);
            if (events == null) throw new IllegalStateException("No breakpoint event");
            boolean hit;
            try {
                hit = events.stream().anyMatch(e -> e instanceof BreakpointEvent b
                    && b.request().equals(point) && b.location().equals(point.location()));
            } finally {
                events.resume();
            }
            if (hit) {
                System.out.println("HIT " + point.location().lineNumber());
                return;
            }
        }
    }

    private static void run(int port) throws Exception {
        AttachingConnector connector = Bootstrap.virtualMachineManager().attachingConnectors()
            .stream().filter(c -> c.name().equals("com.sun.jdi.SocketAttach"))
            .findFirst().orElseThrow();
        var args = connector.defaultArguments();
        args.get("hostname").setValue("127.0.0.1");
        args.get("port").setValue(Integer.toString(port));
        args.get("timeout").setValue("5000");
        VirtualMachine vm = connector.attach(args);
        try {
            loaded(vm, "DebuggerWindowTest");
            var methods = loaded(vm, "DebugEnvironmentProbe").methodsByName("read");
            if (methods.size() != 1) throw new IllegalStateException("Unexpected probe");
            Location entry = methods.get(0).location();
            BreakpointRequest point = vm.eventRequestManager().createBreakpointRequest(entry);
            point.setSuspendPolicy(EventRequest.SUSPEND_EVENT_THREAD);
            point.enable();
            System.out.println("READY");
            var commands = new BufferedReader(new InputStreamReader(System.in));
            String command;
            while ((command = commands.readLine()) != null) {
                if (command.equals("SAMPLE")) sample(vm, point);
                else if (command.equals("CHECK")) {
                    loaded(vm, "DebuggerWindowTest");
                    System.out.println("CONNECTED");
                } else throw new IllegalArgumentException("Unexpected command");
            }
        } finally {
            vm.dispose();
        }
    }

    public static void main(String[] args) {
        try {
            run(Integer.parseInt(args[0]));
        } catch (Exception failure) {
            // Never print transport identifiers or the VM's raw diagnostics.
            System.err.println("Managed breakpoint failed " + failure.getClass().getSimpleName());
            System.exit(1);
        }
    }
}
