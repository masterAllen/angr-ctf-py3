import angr
import claripy
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = '../challenges/03_angr_symbolic_registers'
    project = angr.Project(path_to_binary)

    # not start from main, specify your address
    # 这题不同的是，需要处理 scanf 
    # 1. 要从这条语句后开始执行
    # 2. 需要将寄存器和vector绑定，最后可以从中得到应该的输入
    start_address = 0x8048881  # :integer (probably hexadecimal)
    initial_state = project.factory.blank_state(addr=start_address)

    # Create a symbolic bitvector for register value  
    password_size_in_bits = 32  # :integer
    password0 = claripy.BVS('password0', password_size_in_bits)
    password1 = claripy.BVS('password1', password_size_in_bits)
    password2 = claripy.BVS('password2', password_size_in_bits)

    # Set a register to a symbolic value. 
    initial_state.regs.eax = password0
    initial_state.regs.ebx = password1
    initial_state.regs.edx = password2

    simulation = project.factory.simgr(initial_state)


    # Define a function that checks if you have found the state you are looking for.
    def is_successful(state):
        # Dump whatever has been printed out by the binary so far into a string.
        stdout_output = state.posix.dumps(sys.stdout.fileno())

        if b'Good Job.' in stdout_output:
            return True
        return False

    def should_abort(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())

        if b'Try again.' in stdout_output:
            return True
        return False

    simulation.explore(find=is_successful, avoid=should_abort)

    if simulation.found:
        solution_state = simulation.found[0]

        # solution0 = solution_state.se.eval(password0)
        # 解析获取寄存器应该为多少
        solution0 = format(solution_state.solver.eval(password0), 'x')
        solution1 = format(solution_state.solver.eval(password1), 'x')
        solution2 = format(solution_state.solver.eval(password2), 'x')

        solution = solution0 + " " + solution1 + " " + solution2
        print(solution)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
