import angr
import sys
import claripy
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = "../challenges/15_angr_arbitrary_read" 
    project = angr.Project(path_to_binary, auto_load_libs=False)
    initial_state = project.factory.entry_state()

    class ReplacementScanf(angr.SimProcedure):
        def run(self, format_string, key_address, v4_address):
            scanf0 = claripy.BVS('key', 32)
            scanf1 = claripy.BVS('v4', 20*8)
            # 加上限制
            for char in scanf1.chop(bits=8):
                self.state.add_constraints(char >= 0x20, char <= 0x7e)
            self.state.memory.store(key_address, scanf0, endness=project.arch.memory_endness)
            self.state.memory.store(v4_address, scanf1)

            self.state.globals['solutions'] = (scanf0, scanf1)

    scanf_symbol = '__isoc99_scanf'
    project.hook_symbol(scanf_symbol, ReplacementScanf())

    simulation = project.factory.simgr(initial_state)

    def is_successful(state):
        stdout_output = state.posix.dumps(1)
        stdout_output = state.posix.dumps(1)
        stdout_output = state.posix.dumps(1)
        stdout_output = state.posix.dumps(1)
        print(stdout_output)
        return (b'Good Job.' in stdout_output)

    def should_abort(state):
        stdout_output = state.posix.dumps(1)
        # print(stdout_output)
        return (b'Try again.' in stdout_output)

    simulation.explore(find=is_successful, avoid=should_abort)

    if simulation.found:
        solution_state = simulation.found[0]
        (scanf0, scanf1) = solution_state.globals['solutions']
        solution0 = (solution_state.solver.eval(scanf0))
        solution1 = (solution_state.solver.eval(scanf1,cast_to=bytes))
        print("[+] Success! Solution is: {0} {1}".format(solution0, solution1))
    else:
        raise Exception('Could not find the solution')

if __name__ == "__main__":
    main(sys.argv)
