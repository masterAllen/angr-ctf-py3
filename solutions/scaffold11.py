# 和上一题类似，不过这一次我们 hook 的对象是 scanf 函数
# 之前我们也做了题目，发现 scanf 多输入的话会很烦，这次使用 hook 会简单许多

import angr
import claripy
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = '../challenges/11_angr_sim_scanf'
    project = angr.Project(path_to_binary)

    initial_state = project.factory.entry_state()

    class ReplacementScanf(angr.SimProcedure):
        # scanf("%u %u", s1, s2)
        def run(self, format_string, scanf0_address, scanf1_address):
            scanf0 = claripy.BVS('scanf0', 32)
            scanf1 = claripy.BVS('scanf1', 32)

            # 将这两个变量和它们对应地址进行绑定
            self.state.memory.store(scanf0_address, scanf0, endness=project.arch.memory_endness)
            self.state.memory.store(scanf1_address, scanf1, endness=project.arch.memory_endness)

            # 增加一个全局变量，用来最后追踪这两个变量
            self.state.globals['solution0'] = scanf0
            self.state.globals['solution1'] = scanf1

    scanf_symbol = '__isoc99_scanf'
    project.hook_symbol(scanf_symbol, ReplacementScanf())

    simulation = project.factory.simgr(initial_state)

    def is_successful(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return (b'Good Job.' in stdout_output)

    def should_abort(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return (b'Try again.' in stdout_output)

    simulation.explore(find=is_successful, avoid=should_abort)

    if simulation.found:
        solution_state = simulation.found[0]

        # Grab whatever you set aside in the globals dict.
        stored_solutions0 = solution_state.globals['solution0']
        stored_solutions1 = solution_state.globals['solution1']

        scanf0_solution = solution_state.solver.eval(stored_solutions0)
        scanf1_solution = solution_state.solver.eval(stored_solutions1)

        print(scanf0_solution, scanf1_solution)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
