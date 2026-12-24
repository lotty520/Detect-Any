// Observe only three inert fixtures from the self-targeted test's private directory.
let observer;

rpc.exports = {
    init(stage, parameters) {
        const dir = parameters.directory;
        const suffix = '/' + dir.split('/').pop() + '/libwindow';
        let next = 1;
        observer = Process.attachModuleObserver({
            onAdded(module) {
                if (next <= 3 && module.path.endsWith(suffix + next + '.so')) {
                    File.writeAllText(dir + '/seen' + next, String(next));
                    next++;
                }
            }
        });
        File.writeAllText(dir + '/ready', 'ready');
    }
};
