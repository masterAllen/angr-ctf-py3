# 这道题就是用来熟悉一下 Veritesting 是什么东西
# 他就是能让静态分析变成动态分析，这样缓解了路径爆炸问题
import angr
import claripy
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = "../challenges/12_angr_veritesting" 
    project = angr.Project(path_to_binary)
    initial_state = project.factory.entry_state()
    # 使用 veritesting，可以自动帮我们解决路径爆炸
    simulation = project.factory.simgr(initial_state, veritesting=True)

    def is_successful(state):
        stdout_output = state.posix.dumps(1)
        return (b'Good Job.' in stdout_output)

    def should_abort(state):
        stdout_output = state.posix.dumps(1)
        return (b'Try again.' in stdout_output)

    simulation.explore(find=is_successful, avoid=should_abort)

    if simulation.found:
        for i in simulation.found:
            solution_state = i
            solution = solution_state.posix.dumps(0)
            print("[+] Success! Solution is: {0}".format(solution))
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
