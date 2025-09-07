# 和上一题一样，不过这次我们用 hook 来做，上一题是用的 constraint 
# hook 就是让 angr 执行到某处时，不去执行源程序的语句，而是执行我们定义的函数
import angr
import claripy
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = '../challenges/09_angr_hooks'
    project = angr.Project(path_to_binary)

    # Angr 是可以处理 scanf("%16s") 这种形式的，最初的几道题都是这样的形式
    # Angr 所不能处理的是类似于 scanf("%8s %8s") 这样的形式
    initial_state = project.factory.entry_state()

    # 源程序执行 call check_equals_JZYRTLOHOMSVBMSG
    # 此时使用 hook 让 angr 将这条语句替换成我们下面写的函数
    check_equals_called_address = 0x080486CE
    instruction_to_skip_length = 5

    # 这是必须要有的句子，下面必须接上我们定义的函数
    @project.hook(check_equals_called_address, length=instruction_to_skip_length)
    def skip_check_equals_(state):
        buffer_address = 0x0804A054 
        buffer_length = 16

        user_input_string = state.memory.load( buffer_address, buffer_length)

        check_against_string = 'JZYRTLOHOMSVBMSG' # :string

        # 使用了 eax 作为返回值，所以要赋值
        # 使用 claripy.If(expression, value0, value1) 作为返回值
        # 这条语句相当于if expression then value0 else value1
        # 赋给 state.regs.eax，相当于是使用了 eax 作为返回值
        register_size = 32
        state.regs.eax = claripy.If(
            user_input_string == check_against_string, 
            claripy.BVV(1, register_size), 
            claripy.BVV(0, register_size)
        )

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
        solution = solution_state.posix.dumps(0)
        print(solution)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
