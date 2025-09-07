# 和上一题很像，但是有特别多的分支调用 call check_equal 这条语句。 
# 所以不能像上一题一样通过给出 call check_equal 的地址来实现 hook 函数替代。
# 所以这一次我们要让 check_equal 这个函数来被替代为我们自己定义的函数

import angr
import claripy
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = '../challenges/10_angr_simprocedures'
    project = angr.Project(path_to_binary)
    initial_state = project.factory.entry_state()

    ########################### 替代样式 #############################################
    #
    # int add_if_positive(int a, int b) {
    #   if (a >= 0 && b >= 0) return a + b;
    #   else return 0;
    # }
    #
    # class ReplacementAddIfPositive(angr.SimProcedure):
    #   def run(self, a, b):
    #     if a >= 0 and b >=0:
    #       return a + b
    #     else:
    #       return 0
    #
    ####################################################################################
    class ReplacementCheckEquals(angr.SimProcedure):
        def run(self, to_check_addr, to_check_len):
            user_input_buffer_address = to_check_addr 
            user_input_buffer_length = to_check_len

            user_input_string = self.state.memory.load(
                user_input_buffer_address,
                user_input_buffer_length
            )
            check_against_string = 'CXGJBOIZFVTXMYGN'
  
            is_equal = (user_input_string == check_against_string)
            return claripy.If(is_equal, claripy.BVV(1, 32), claripy.BVV(0, 32))

    # 给定函数名，进行 hook 绑定
    check_equals_symbol = 'check_equals_CXGJBOIZFVTXMYGN'
    project.hook_symbol(check_equals_symbol, ReplacementCheckEquals())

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
