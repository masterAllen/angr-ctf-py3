# 本题主要目标是解决静态编译的文件
# 静态编译为什么单独说呢，因为 Angr 会自动将一些常见的库函数替换成分析速度快很多的 simprocedure.
# 所以静态编译已经把库函数编译成静态函数了，Angr 没有办法去替换，所以利用 hook 手动替换
# 常用的 simprocedure 访问如: angr.SIM_PROCEDURES['libc']['printf']
# 要特别注意: 需要替换 __libc_start_main，并且该函数是 ['glibc']，不是 libc
import angr
import claripy
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = "../challenges/13_angr_static_binary" 
    project = angr.Project(path_to_binary, auto_load_libs=False)
    initial_state = project.factory.entry_state()

    project.hook(0x804fa10, angr.SIM_PROCEDURES['libc']['printf']())
    project.hook(0x804fa70, angr.SIM_PROCEDURES['libc']['scanf']())
    project.hook(0x8050350, angr.SIM_PROCEDURES['libc']['puts']())
    project.hook(0x8048cb0, angr.SIM_PROCEDURES['glibc']['__libc_start_main']())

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

if __name__ == "__main__":
    main(sys.argv)
