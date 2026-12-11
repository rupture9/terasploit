#define PY_SSIZE_T_CLEAN
#ifndef Py_LIMITED_API
#define Py_LIMITED_API 0x030A0000
#endif
#include <Python.h>
#include <string.h>

typedef struct {
    PyObject *os_module;
    PyObject *os_path;
    PyObject *modules;
    double latest_mtime;
    int collect_modules;
} ScanState;

static int ignore_os_error(void)
{
    if (PyErr_ExceptionMatches(PyExc_OSError)) {
        PyErr_Clear();
        return 1;
    }

    return 0;
}

static PyObject *join_path(
    ScanState *state,
    PyObject *parent,
    PyObject *name
)
{
    return PyObject_CallMethod(state->os_path, "join", "OO", parent, name);
}

static PyObject *append_component(PyObject *prefix, PyObject *component)
{
    if (PyUnicode_GetLength(prefix) == 0) {
        return Py_NewRef(component);
    }

    PyObject *separator = PyUnicode_FromString(".");
    if (separator == NULL) {
        return NULL;
    }

    PyObject *partial = PyUnicode_Concat(prefix, separator);
    Py_DECREF(separator);
    if (partial == NULL) {
        return NULL;
    }

    PyObject *result = PyUnicode_Concat(partial, component);
    Py_DECREF(partial);
    return result;
}

static PyObject *module_name_from_filename(
    PyObject *prefix,
    PyObject *filename
)
{
    Py_ssize_t length = PyUnicode_GetLength(filename);
    if (length <= 3) {
        Py_RETURN_NONE;
    }

    PyObject *stem = PyUnicode_Substring(filename, 0, length - 3);
    if (stem == NULL) {
        return NULL;
    }

    PyObject *name = append_component(prefix, stem);
    Py_DECREF(stem);
    return name;
}

static int update_latest_mtime(ScanState *state, PyObject *path)
{
    PyObject *stat_result = PyObject_CallMethod(
        state->os_module,
        "stat",
        "O",
        path
    );
    if (stat_result == NULL) {
        return ignore_os_error() ? 0 : -1;
    }

    PyObject *mtime = PyObject_GetAttrString(stat_result, "st_mtime");
    Py_DECREF(stat_result);
    if (mtime == NULL) {
        return -1;
    }

    double value = PyFloat_AsDouble(mtime);
    Py_DECREF(mtime);
    if (PyErr_Occurred()) {
        return -1;
    }

    if (value > state->latest_mtime) {
        state->latest_mtime = value;
    }

    return 0;
}

static int entry_is_directory(PyObject *entry)
{
    PyObject *method = PyObject_GetAttrString(entry, "is_dir");
    if (method == NULL) {
        return -1;
    }

    PyObject *args = PyTuple_New(0);
    PyObject *kwargs = Py_BuildValue("{s:O}", "follow_symlinks", Py_False);
    if (args == NULL || kwargs == NULL) {
        Py_XDECREF(args);
        Py_XDECREF(kwargs);
        Py_DECREF(method);
        return -1;
    }

    PyObject *result = PyObject_Call(method, args, kwargs);
    Py_DECREF(method);
    Py_DECREF(args);
    Py_DECREF(kwargs);
    if (result == NULL) {
        return ignore_os_error() ? 0 : -1;
    }

    int is_directory = PyObject_IsTrue(result);
    Py_DECREF(result);
    return is_directory;
}

static int add_directory_to_stack(
    PyObject *stack,
    PyObject *directory,
    PyObject *prefix
)
{
    PyObject *item = PyTuple_Pack(2, directory, prefix);
    if (item == NULL) {
        return -1;
    }

    int result = PyList_Append(stack, item);
    Py_DECREF(item);
    return result;
}

static int scan_directory(
    ScanState *state,
    PyObject *directory,
    PyObject *prefix,
    PyObject *stack
)
{
    if (update_latest_mtime(state, directory) < 0) {
        return -1;
    }

    PyObject *iterator = PyObject_CallMethod(
        state->os_module,
        "scandir",
        "O",
        directory
    );
    if (iterator == NULL) {
        return ignore_os_error() ? 0 : -1;
    }

    PyObject *entry;
    while ((entry = PyIter_Next(iterator)) != NULL) {
        PyObject *filename = PyObject_GetAttrString(entry, "name");
        if (filename == NULL) {
            Py_DECREF(entry);
            goto error;
        }

        if (!PyUnicode_Check(filename)) {
            Py_DECREF(filename);
            Py_DECREF(entry);
            continue;
        }

        PyObject *filepath = join_path(state, directory, filename);
        if (filepath == NULL) {
            Py_DECREF(filename);
            Py_DECREF(entry);
            goto error;
        }

        if (update_latest_mtime(state, filepath) < 0) {
            Py_DECREF(filename);
            Py_DECREF(filepath);
            Py_DECREF(entry);
            goto error;
        }

        int is_directory = entry_is_directory(entry);
        Py_DECREF(entry);
        if (is_directory < 0) {
            Py_DECREF(filename);
            Py_DECREF(filepath);
            goto error;
        }

        if (is_directory) {
            PyObject *child_prefix = state->collect_modules
                ? append_component(prefix, filename)
                : Py_NewRef(prefix);
            if (child_prefix == NULL) {
                Py_DECREF(filename);
                Py_DECREF(filepath);
                goto error;
            }

            int result = add_directory_to_stack(
                stack,
                filepath,
                child_prefix
            );
            Py_DECREF(child_prefix);
            Py_DECREF(filename);
            Py_DECREF(filepath);
            if (result < 0) {
                goto error;
            }
            continue;
        }

        if (!state->collect_modules) {
            Py_DECREF(filename);
            Py_DECREF(filepath);
            continue;
        }

        Py_ssize_t filename_length = PyUnicode_GetLength(filename);
        PyObject *suffix = PyUnicode_FromString(".py");
        if (suffix == NULL) {
            Py_DECREF(filename);
            Py_DECREF(filepath);
            goto error;
        }

        int is_python_file = PyUnicode_Tailmatch(
            filename,
            suffix,
            0,
            filename_length,
            1
        );
        Py_DECREF(suffix);
        if (is_python_file < 0) {
            Py_DECREF(filename);
            Py_DECREF(filepath);
            goto error;
        }

        int is_init = PyUnicode_CompareWithASCIIString(
            filename,
            "__init__.py"
        ) == 0;
        PyObject *module_name = NULL;

        if (is_python_file && !is_init) {
            module_name = module_name_from_filename(prefix, filename);
        }
        Py_DECREF(filename);

        if (module_name == NULL) {
            Py_DECREF(filepath);
            if (PyErr_Occurred()) {
                goto error;
            }
            continue;
        }

        const char *name_utf8 = PyUnicode_AsUTF8AndSize(module_name, NULL);
        if (name_utf8 == NULL) {
            Py_DECREF(module_name);
            Py_DECREF(filepath);
            goto error;
        }

        if (strstr(name_utf8, "payload.stages.") != NULL) {
            Py_DECREF(module_name);
            Py_DECREF(filepath);
            continue;
        }

        int result = PyDict_SetItem(state->modules, module_name, filepath);
        Py_DECREF(module_name);
        Py_DECREF(filepath);
        if (result < 0) {
            goto error;
        }
    }

    Py_DECREF(iterator);
    if (PyErr_Occurred()) {
        return -1;
    }
    return 0;

error:
    Py_DECREF(iterator);
    return -1;
}

static int run_scan(ScanState *state, PyObject *base_directory)
{
    PyObject *stack = PyList_New(0);
    PyObject *empty_prefix = PyUnicode_FromString("");
    if (stack == NULL || empty_prefix == NULL) {
        Py_XDECREF(stack);
        Py_XDECREF(empty_prefix);
        return -1;
    }

    if (add_directory_to_stack(stack, base_directory, empty_prefix) < 0) {
        Py_DECREF(stack);
        Py_DECREF(empty_prefix);
        return -1;
    }
    Py_DECREF(empty_prefix);

    while (PyList_Size(stack) > 0) {
        PyObject *item = PyObject_CallMethod(stack, "pop", NULL);
        if (item == NULL) {
            Py_DECREF(stack);
            return -1;
        }

        PyObject *directory = PyTuple_GetItem(item, 0);
        PyObject *prefix = PyTuple_GetItem(item, 1);
        int result = scan_directory(state, directory, prefix, stack);
        Py_DECREF(item);
        if (result < 0) {
            Py_DECREF(stack);
            return -1;
        }
    }

    Py_DECREF(stack);
    return 0;
}

static void cleanup_state(ScanState *state)
{
    Py_CLEAR(state->os_module);
    Py_CLEAR(state->os_path);
    Py_CLEAR(state->modules);
}

static int initialize_state(ScanState *state, int collect_modules)
{
    state->os_module = PyImport_ImportModule("os");
    state->os_path = PyImport_ImportModule("os.path");
    state->modules = collect_modules ? PyDict_New() : Py_NewRef(Py_None);
    state->latest_mtime = 0.0;
    state->collect_modules = collect_modules;

    if (state->os_module == NULL ||
        state->os_path == NULL ||
        state->modules == NULL) {
        cleanup_state(state);
        return -1;
    }
    return 0;
}

static PyObject *scan_internal(PyObject *base_directory, int collect_modules)
{
    ScanState state = {0};
    if (initialize_state(&state, collect_modules) < 0) {
        return NULL;
    }

    if (run_scan(&state, base_directory) < 0) {
        cleanup_state(&state);
        return NULL;
    }

    PyObject *result = Py_BuildValue(
        "(dO)",
        state.latest_mtime,
        state.modules
    );
    cleanup_state(&state);
    return result;
}

static PyObject *scan_paths(
    PyObject *Py_UNUSED(self),
    PyObject *args,
    PyObject *kwargs
)
{
    static char *kwlist[] = {"base_directory", "collect_modules", NULL};
    PyObject *base_directory = NULL;
    int collect_modules = 1;

    if (!PyArg_ParseTupleAndKeywords(
        args,
        kwargs,
        "U|p",
        kwlist,
        &base_directory,
        &collect_modules
    )) {
        return NULL;
    }

    return scan_internal(base_directory, collect_modules);
}

static PyObject *scan_modules(
    PyObject *Py_UNUSED(self),
    PyObject *args
)
{
    PyObject *base_directory = NULL;
    if (!PyArg_ParseTuple(args, "U", &base_directory)) {
        return NULL;
    }

    PyObject *scan_result = scan_internal(base_directory, 1);
    if (scan_result == NULL) {
        return NULL;
    }

    PyObject *mtime = PyTuple_GetItem(scan_result, 0);
    PyObject *modules = PyTuple_GetItem(scan_result, 1);
    PyObject *result = PyTuple_Pack(2, modules, mtime);
    Py_DECREF(scan_result);
    return result;
}

static PyObject *latest_mtime(
    PyObject *Py_UNUSED(self),
    PyObject *args
)
{
    PyObject *base_directory = NULL;
    if (!PyArg_ParseTuple(args, "U", &base_directory)) {
        return NULL;
    }

    PyObject *scan_result = scan_internal(base_directory, 0);
    if (scan_result == NULL) {
        return NULL;
    }

    PyObject *result = Py_NewRef(PyTuple_GetItem(scan_result, 0));
    Py_DECREF(scan_result);
    return result;
}

static PyMethodDef module_methods[] = {
    {
        "scan",
        (PyCFunction)scan_paths,
        METH_VARARGS | METH_KEYWORDS,
        "Return (latest_mtime, modules_or_None) for a directory tree."
    },
    {
        "scan_modules",
        scan_modules,
        METH_VARARGS,
        "Return (modules, latest_mtime) for a directory tree."
    },
    {
        "latest_mtime",
        latest_mtime,
        METH_VARARGS,
        "Return the latest modification time in a directory tree."
    },
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef module_def = {
    PyModuleDef_HEAD_INIT,
    "path_native",
    NULL,
    -1,
    module_methods
};

PyMODINIT_FUNC PyInit_path_native(void)
{
    return PyModule_Create(&module_def);
}
