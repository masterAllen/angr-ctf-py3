import angr
import claripy
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = '../challenges/04_angr_symbolic_stack'
    project = angr.Project(path_to_binary)

    start_address = 0x080486B2
    initial_state = project.factory.blank_state(addr=start_address)

    # 和上一题不同的是，本题的 scanf 后变量是存储在栈上(之前是存在寄存器中)
    # 1. 不能像上一题一样从 scanf 一结束后就开始执行分析，至于从哪里，看第 2 点
    # 2. 现在需要插入这样的语句: (change esp)(push value)(change esp)(push value)...
    # 3. 对于本题来说，变量分别存储在 (ebp - 0xc)(ebp - 0x10)
    initial_state.regs.ebp = initial_state.regs.esp

    password0 = claripy.BVS('password0', 32)
    password1 = claripy.BVS('password1', 32)

    padding_length_in_bytes = 0x08  # :integer
    initial_state.regs.esp -= padding_length_in_bytes

    initial_state.stack_push(password0)
    initial_state.stack_push(password1)

    simulation = project.factory.simgr(initial_state)

    def is_successful(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        if b'Good Job.\n' in stdout_output:
            return True
        return False

    def should_abort(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        if b'Try again.\n' in stdout_output:
            return True
        return False

    simulation.explore(find=is_successful, avoid=should_abort)

    if simulation.found:
        solution_state = simulation.found[0]

        solution0 = (solution_state.solver.eval(password0))
        solution1 = (solution_state.solver.eval(password1))

        print( solution0, solution1)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
