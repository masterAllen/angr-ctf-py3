# 所谓符号执行就是把程序中的变量符号化去模拟程序运行，搜集路径约束条件并使用约束求解器对其进行求解后得到结果。
# 当一个程序存在循环结构时，即使逻辑十分简单也可能会产生规模十分巨大的执行路径。当程序中存在循环结构展开时，可能会导致程序分支路径数呈指数级增长，即路径爆炸问题。
# 所以如果有许多循环，符号执行的效率会下降非常明显，之前的题目也有循环，但是我们不可避免。
# 这道题的最后比对用了循环，之前都是直接 input == 'aaaaa' 这样，而这道题用来 for 循环，所以我们要改善这一点。
import angr
import claripy
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = '../challenges/08_angr_constraints'
    project = angr.Project(path_to_binary)

    initial_state = project.factory.entry_state()

    simulation = project.factory.simgr(initial_state)

    address_to_check_constraint = 0x08048684
    simulation.explore(find=address_to_check_constraint)

    if simulation.found:
        solution_state = simulation.found[0]

        constrained_parameter_bitvector = solution_state.memory.load( 0x0804A050, 16 )
        constrained_parameter_desired_value = 'WOZOOZYHBGGPMALO' # :string
        constraint_expression = (constrained_parameter_bitvector == constrained_parameter_desired_value)

        # 把这个条件加到 solution 中
        solution_state.solver.add( constraint_expression )
        print(solution_state.posix.dumps(sys.stdin.fileno()))
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
