import angr
import claripy
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = '../challenges/05_angr_symbolic_memory'
    project = angr.Project(path_to_binary)

    # 0x0804861C: after scanf()
    start_address = 0x0804861C
    initial_state = project.factory.blank_state(addr=start_address)

    # scanf("%8s %8s %8s %8s").
    # 本题的变量都在 BSS 段上
    # 1. 所以本题还是比较简单的，因为输入的变量的地址都是已知的
    # 2. 将这些地址和data绑定，然后分析，最后得到这些data
    password_size_in_bits = 64
    password0 = claripy.BVS('password0', password_size_in_bits)
    password1 = claripy.BVS('password1', password_size_in_bits)
    password2 = claripy.BVS('password2', password_size_in_bits)
    password3 = claripy.BVS('password3', password_size_in_bits)

    # position <--> data
    password0_address = 0x8E72E40
    initial_state.memory.store(password0_address, password0)
    initial_state.memory.store(password0_address + 0x8,  password1)
    initial_state.memory.store(password0_address + 0x10, password2)
    initial_state.memory.store(password0_address + 0x18, password3) 

    simulation = project.factory.simgr(initial_state)

    def is_successful(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return (b'Good Job.' in stdout_output)

    def should_abort(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return (b'Try again.' in stdout_output)

    sucess_addr = 0x0804868D
    simulation.explore(find=sucess_addr, avoid=should_abort)

    if simulation.found:
        solution_state = simulation.found[0]

        solution0 = solution_state.solver.eval(password0,cast_to=bytes)
        solution1 = solution_state.solver.eval(password1,cast_to=bytes)
        solution2 = solution_state.solver.eval(password2,cast_to=bytes)
        solution3 = solution_state.solver.eval(password3,cast_to=bytes)

        solution = solution0 + b" " + solution1 + b" " + solution2 + b" " + solution3
        print(solution)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
