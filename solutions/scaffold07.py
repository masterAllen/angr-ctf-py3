from pwn import *
import angr
import claripy
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = '../challenges/07_angr_symbolic_file'
    project = angr.Project(path_to_binary)

    start_address = 0x080488EE
    initial_state = project.factory.entry_state()
    # initial_state = project.factory.blank_state(addr=start_address)

    filename = 'MEICHDQF.txt'
    filesize = 0x40 # 64bit

    # 和文件绑定
    # password = claripy.BVS('password', filesize)
    # password_file = angr.storage.SimFile(filename, content=password, size=filesize)
    password_file = angr.storage.SimFile(filename, size=filesize)
    initial_state.fs.insert(filename, password_file)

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
        solution = solution_state.posix.dumps(sys.stdin.fileno())
        # solution = solution_state.solver.eval(password, cast_to=bytes)
        print(solution)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    solution = main(sys.argv)
