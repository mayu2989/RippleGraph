'use strict';
// Called by the trusted virtual compiler host. Uploaded JS only enters as AST data.
const METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options']);
const NEST_METHODS = new Map([...METHODS].map(method => [method[0].toUpperCase() + method.slice(1), method.toUpperCase()]));
const NEST_SWAGGER_METADATA = new Set(['ApiBearerAuth', 'ApiTags', 'ApiOperation', 'ApiResponse']);
const NEST_ROUTE_METADATA = new Set(['HttpCode', 'UsePipes']);
const MAX_OBSERVATIONS = 4000;

module.exports = function collect(context) {
    const {ts, checker, sources, project, packages, nodeKeys, symbolKinds, coords, walk, results,
        virtualRoot, declared, resolutionKnown, resolveSource} = context;
    const owners = new Map();
    const chainOwners = new Map();
    const renderRoots = new Map();
    const damaged = new Set();
    const requireBindings = new Map();
    const moduleExports = new Map();
    let count = 0;

    function evidence(node) {
        const source = node.getSourceFile();
        return {file: source.fileName.slice(virtualRoot.length), ...coords(node, source)};
    }

    function emit(node, row) {
        const site = evidence(node);
        const result = results[site.file];
        if (!result || result.status === 'parse_error') return;
        result.architecture ??= [];
        if (count >= MAX_OBSERVATIONS) {
            if (count++ === MAX_OBSERVATIONS) result.architecture.push({kind: 'withheld', reason: 'framework_observation_budget', evidence: site});
            return;
        }
        count++;
        result.architecture.push({...row, evidence: site});
    }

    function declaration(expression) {
        if (!expression) return null;
        let symbol = checker.getSymbolAtLocation(expression);
        if (symbol && symbol.flags & ts.SymbolFlags.Alias) symbol = checker.getAliasedSymbol(symbol);
        return symbol?.declarations?.length === 1 ? symbol.declarations[0] : null;
    }

    function constant(variable) {
        return ts.isVariableDeclaration(variable) && ts.isIdentifier(variable.name) &&
            Boolean(variable.parent.flags & ts.NodeFlags.Const);
    }

    function commonJsExport(node) {
        return ts.isPropertyAccessExpression(node) && node.name.text === 'exports' &&
            ts.isIdentifier(node.expression) && node.expression.text === 'module';
    }

    function unshadowed(node, name) {
        if (!ts.isIdentifier(node) || node.text !== name) return false;
        return !(checker.getSymbolAtLocation(node)?.declarations ?? []).some(item =>
            project.has(item.getSourceFile().fileName) && !ts.isSourceFile(item) &&
            !(name === 'module' && ts.isBinaryExpression(item) && commonJsExport(item.left)) &&
            !(name === 'exports' && ts.isPropertyAccessExpression(item) && ts.isIdentifier(item.expression) &&
                item.expression.text === 'exports' && repeatableAssignment(item.parent) && item.parent.left === item));
    }

    function requiredArgument(node) {
        if (!node || !ts.isCallExpression(node) || node.questionDotToken || node.arguments.length !== 1 ||
            !unshadowed(node.expression, 'require') || !ts.isStringLiteral(node.arguments[0])) return null;
        return node.arguments[0];
    }

    function expressVariableDeclaration(expression) {
        const direct = declaration(expression);
        if (direct || !ts.isIdentifier(expression)) return direct;
        const ds = checker.getSymbolAtLocation(expression)?.declarations ?? [];
        const vars = ds.filter(d => constant(d));
        if (vars.length !== 1 || !ds.every(d => {
            if (d === vars[0]) return true;
            if (!ts.isIdentifier(d) || d.getSourceFile() !== vars[0].getSourceFile() ||
                !ts.isPropertyAccessExpression(d.parent) || d.parent.expression !== d || d.parent.name.text !== 'locals' ||
                !ts.isPropertyAccessExpression(d.parent.parent) || d.parent.parent.expression !== d.parent) return false;
            const assignment = d.parent.parent.parent;
            return repeatableAssignment(assignment) && assignment.left === d.parent.parent;
        })) return null;
        return vars[0];
    }

    function routerDeclaration(expression) {
        const resolved = chainOwners.get(expression) ?? expressVariableDeclaration(expression);
        if (!resolved || !constant(resolved)) return resolved;
        if (requireBindings.has(resolved)) return requireBindings.get(resolved);
        const argument = requiredArgument(resolved.initializer);
        if (!argument || !/^\.\.?\//.test(argument.text)) return resolved;
        const source = resolveSource(argument.text, resolved.getSourceFile().fileName);
        if (source && project.has(source.fileName) && !source.parseDiagnostics?.length && !moduleExports.has(source)) {
            const assignments = [];
            walk(source, node => {
                if (!repeatableAssignment(node) || !commonJsExport(node.left) || !unshadowed(node.left.expression, 'module')) return;
                assignments.push(node);
            });
            const assignment = assignments[0];
            const unique = assignments.length === 1 && assignment.operatorToken.kind === ts.SyntaxKind.EqualsToken && topLevel(assignment);
            moduleExports.set(source, unique ? declaration(assignment.right) : null);
        }
        const target = moduleExports.get(source) ?? null;
        requireBindings.set(resolved, target);
        return target;
    }

    function external(name, member, site, declarations) {
        if (!ts.isStringLiteral(name)) return null;
        const specifier = name.text;
        const pkg = specifier === 'react-dom/client' ? 'react-dom' : specifier;
        if (!declared.includes(pkg)) return null;
        const expectedTypes = pkg.startsWith('@') ? '@types/' + pkg.slice(1).replace('/', '__') : '@types/' + pkg;
        if (declarations.length) {
            const valid = declarations.every(item => packages.some(([root, meta]) =>
                item.getSourceFile().fileName.startsWith(virtualRoot + root + '/') &&
                (meta.name === pkg || meta.name === expectedTypes)));
            if (!valid) return null;
        } else if (!resolutionKnown) return null;
        return {specifier, member, at: evidence(site), registration: declarations.length ? 'REGISTERED_DECLARATION' : 'DECLARED_IMPORT'};
    }

    function required(node) {
        const argument = requiredArgument(node);
        if (!argument) return null;
        const imported = checker.getSymbolAtLocation(argument);
        return external(argument, 'default', node, imported?.declarations ?? []);
    }

    function origin(expr) {
        if (!expr) return null;
        if (ts.isPropertyAccessExpression(expr) && !expr.questionDotToken) {
            const found = origin(expr.expression);
            if (!found) return null;
            const member = ['default', '*'].includes(found.member) ? expr.name.text : `${found.member}.${expr.name.text}`;
            return {...found, member};
        }
        if (!ts.isIdentifier(expr)) return required(expr);
        const symbol = checker.getSymbolAtLocation(expr);
        if (symbol?.declarations?.length !== 1) return null;
        const decl = symbol.declarations[0];
        let clause, member;
        if (ts.isImportSpecifier(decl) && !decl.isTypeOnly) {
            clause = decl.parent.parent;
            member = (decl.propertyName ?? decl.name).text;
        } else if (ts.isNamespaceImport(decl)) {
            clause = decl.parent;
            member = '*';
        } else if (ts.isImportClause(decl)) {
            clause = decl;
            member = 'default';
        } else if (constant(decl)) {
            return required(decl.initializer);
        } else if (ts.isBindingElement(decl) && ts.isObjectBindingPattern(decl.parent) &&
                   ts.isVariableDeclaration(decl.parent.parent) && decl.parent.parent.parent.flags & ts.NodeFlags.Const &&
                   !decl.dotDotDotToken && !decl.initializer && ts.isIdentifier(decl.propertyName ?? decl.name)) {
            const found = required(decl.parent.parent.initializer);
            return found ? {...found, member: (decl.propertyName ?? decl.name).text} : null;
        } else return null;
        if (clause.isTypeOnly || !ts.isImportDeclaration(clause.parent)) return null;
        const target = symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : undefined;
        const declarations = target?.declarations ?? [];
        return external(clause.parent.moduleSpecifier, member, decl, declarations);
    }

    function literalPath(node, prefix = false, allowRelative = false) {
        if (!node) return prefix ? '' : null;
        if (!ts.isStringLiteral(node) && !ts.isNoSubstitutionTemplateLiteral(node)) return null;
        let path = node.text;
        if (!path) return prefix ? '' : null;
        if (!path.startsWith('/')) {
            if (!allowRelative) return null;
            path = '/' + path;
        }
        const segments = path.split('/').slice(1);
        if (path.length > 512 || path.includes('//') || segments.some(part => part === '.' || part === '..' ||
            !/^(?:[a-zA-Z0-9_~.-]*|:[a-zA-Z_][a-zA-Z_0-9]*)$/.test(part))) return null;
        if (prefix && segments.some(part => part.startsWith(':'))) return null;
        path = path.replace(/:([a-zA-Z_][a-zA-Z_0-9]*)/g, '{$1}');
        return prefix ? path.replace(/\/$/, '') : path;
    }

    // CommonJS property registration: resolve the compiler's unique export declaration
    // to its actual indexed implementation. Only direct immutable relative require
    // bindings and single top-level assignments are supported, never dynamic exports.
    const commonJsSafety = new Map();
    function commonJsHandler(node) {
        if (!ts.isPropertyAccessExpression(node) || node.questionDotToken) return null;
        const bindings = checker.getSymbolAtLocation(node.expression)?.declarations ?? [];
        const binding = bindings.length === 1 ? bindings[0] : null;
        if (!binding || !constant(binding) || damaged.has(binding) ||
            !ts.isSourceFile(binding.parent.parent.parent) || binding.getEnd() > node.getStart()) return null;
        const argument = requiredArgument(binding.initializer);
        if (!argument || !/^\.\.?\//.test(argument.text)) return null;
        const source = resolveSource(argument.text, binding.getSourceFile().fileName);
        if (!source || !project.has(source.fileName) || source.parseDiagnostics?.length) return null;
        const exported = declaration(node);
        if (!exported || exported.getSourceFile() !== source || !ts.isPropertyAccessExpression(exported) ||
            exported.name.text !== node.name.text || !ts.isIdentifier(exported.expression) || exported.expression.text !== 'exports' ||
            !unshadowed(exported.expression, 'exports')) return null;
        const assignment = exported.parent;
        if (!repeatableAssignment(assignment) || assignment.left !== exported ||
            assignment.operatorToken.kind !== ts.SyntaxKind.EqualsToken || !topLevel(assignment)) return null;
        if (!commonJsSafety.has(source)) {
            let safe = true;
            const writes = new Map();
            walk(source, item => {
                if (ts.isIdentifier(item) && item.text === 'exports' && unshadowed(item, 'exports') &&
                    !(ts.isPropertyAccessExpression(item.parent) && item.parent.expression === item)) safe = false;
                if (commonJsExport(item) && unshadowed(item.expression, 'module')) safe = false;
                const write = repeatableAssignment(item) ? item.left :
                    ts.isDeleteExpression(item) ? item.expression :
                    (ts.isPrefixUnaryExpression(item) || ts.isPostfixUnaryExpression(item)) &&
                    [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(item.operator) ? item.operand : null;
                if (!write) return;
                if (commonJsExport(write) || ts.isIdentifier(write) && write.text === 'exports' ||
                    ts.isElementAccessExpression(write) && ts.isIdentifier(write.expression) && ['exports','module'].includes(write.expression.text)) safe = false;
                if (ts.isPropertyAccessExpression(write) && ts.isIdentifier(write.expression) && write.expression.text === 'exports') {
                    const name = write.name.text;
                    writes.set(name, (writes.get(name) ?? 0) + 1);
                }
            });
            commonJsSafety.set(source, {safe, writes});
        }
        const safety = commonJsSafety.get(source);
        if (!safety.safe || safety.writes.get(exported.name.text) !== 1) return null;
        const target = functionTarget(assignment.right);
        return target ? {target, support: [evidence(binding), evidence(assignment)]} : null;
    }

    function functionTarget(node) {
        if (!node) return null;
        const target = ts.isArrowFunction(node) || ts.isFunctionExpression(node) ? node : declaration(node);
        const key = nodeKeys.get(target);
        return ['function', 'method'].includes(symbolKinds.get(key)) ? key : null;
    }

    function repeatableAssignment(node) {
        return ts.isBinaryExpression(node) && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
            node.operatorToken.kind <= ts.SyntaxKind.LastAssignment;
    }

    function topLevel(node) {
        return ts.isExpressionStatement(node.parent) && ts.isSourceFile(node.parent.parent);
    }

    function decorators(node) {
        return ts.canHaveDecorators(node) ? ts.getDecorators(node) ?? [] : [];
    }

    function decoratorCalls(node, specifier) {
        return decorators(node).flatMap(decorator => {
            const call = decorator.expression;
            const binding = ts.isCallExpression(call) ? origin(call.expression) : null;
            return binding?.specifier === specifier ? [{call, binding}] : [];
        });
    }

    // Allow only imported, explicitly supported non-routing decorators.
    function nestMetadata(node, primary, method = false) {
        const support = [];
        for (const decorator of decorators(node)) {
            const call = decorator.expression;
            if (call === primary) continue;
            const binding = ts.isCallExpression(call) && !call.questionDotToken ? origin(call.expression) : null;
            if (!binding || !(binding.specifier === '@nestjs/swagger' && NEST_SWAGGER_METADATA.has(binding.member) ||
                binding.specifier === '@nestjs/common' && (method && NEST_ROUTE_METADATA.has(binding.member) ||
                    binding.member === 'UseGuards' && call.arguments.length > 0 &&
                    call.arguments.every(arg => !ts.isSpreadElement(arg))))) return null;
            support.push(binding.at, evidence(call));
        }
        return support;
    }

    // Direct top-level bootstrap, optionally with one inline rejection handler.
    function nestBootstrapSite(fn) {
        if (!ts.isFunctionDeclaration(fn) || !ts.isSourceFile(fn.parent) || !fn.body || fn.parameters.length) return null;
        const sites = [];
        for (const statement of fn.parent.statements) {
            if (!ts.isExpressionStatement(statement) || !ts.isCallExpression(statement.expression)) continue;
            const outer = statement.expression;
            let call = outer;
            if (ts.isPropertyAccessExpression(outer.expression) && outer.expression.name.text === 'catch') {
                if (!fn.modifiers?.some(mod => mod.kind === ts.SyntaxKind.AsyncKeyword) || outer.questionDotToken ||
                    outer.expression.questionDotToken || outer.arguments.length !== 1 ||
                    !(ts.isArrowFunction(outer.arguments[0]) || ts.isFunctionExpression(outer.arguments[0])) ||
                    !ts.isCallExpression(outer.expression.expression)) continue;
                call = outer.expression.expression;
            }
            if (!call.questionDotToken && !call.arguments.length && ts.isIdentifier(call.expression) &&
                declaration(call.expression) === fn) sites.push(statement);
        }
        return sites.length === 1 ? sites[0] : null;
    }

    function reactComponent(node) {
        if (!node) return null;
        if (ts.isParenthesizedExpression(node)) return reactComponent(node.expression);
        if (!ts.isJsxElement(node) && !ts.isJsxSelfClosingElement(node)) return null;
        const tag = ts.isJsxElement(node) ? node.openingElement.tagName : node.tagName;
        if (ts.isIdentifier(tag) && /^[a-z]/.test(tag.text)) return null;
        const binding = origin(tag);
        if (binding?.specifier === 'react' && binding.member === 'StrictMode' && ts.isJsxElement(node)) {
            const children = node.children.filter(child => !ts.isJsxText(child) || child.text.trim());
            return children.length === 1 ? reactComponent(children[0]) : null;
        }
        const key = nodeKeys.get(declaration(tag));
        return ['class', 'function'].includes(symbolKinds.get(key)) ? key : null;
    }

    function collectNest(node) {
        if (!nodeKeys.has(node)) return;
        const owner = nodeKeys.get(node);
        const bindings = decoratorCalls(node, '@nestjs/common');
        const controller = bindings.find(({binding}) => binding.member === 'Controller');
        const module = bindings.find(({binding}) => binding.member === 'Module');
        const controllerSupport = controller ? nestMetadata(node, controller.call) : null;
        if (controller && controllerSupport !== null) {
            const prefix = controller.call.arguments.length <= 1 ? literalPath(controller.call.arguments[0], true, true) : null;
            for (const method of node.members) {
                if (!ts.isMethodDeclaration(method)) continue;
                const calls = decoratorCalls(method, '@nestjs/common').filter(({binding}) => NEST_METHODS.has(binding.member));
                if (!calls.length) continue;
                const [{call, binding}] = calls;
                const arg = call.arguments[0];
                const path = !arg || (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) && !arg.text ? '' :
                    literalPath(arg, false, true);
                const target = nodeKeys.get(method);
                const methodSupport = nestMetadata(method, call, true);
                if (calls.length !== 1 || methodSupport === null || call.arguments.length > 1 || prefix === null || path === null || !target || !method.body) {
                    emit(call, {kind: 'withheld', framework: 'NestJS', reason: 'unsupported_controller_or_route_declaration', owner});
                    continue;
                }
                emit(call, {kind: 'nest_route', owner, target, method: NEST_METHODS.get(binding.member), path: prefix + path,
                    support: [controller.binding.at, evidence(controller.call), binding.at, ...controllerSupport, ...methodSupport]});
            }
        } else if (controller) {
            emit(controller.call, {kind: 'withheld', framework: 'NestJS', reason: 'multiple_controller_decorators', owner});
        }
        if (!module || decorators(node).length !== 1) return;
        const [metadata] = module.call.arguments;
        if (module.call.arguments.length !== 1 || !ts.isObjectLiteralExpression(metadata) || metadata.properties.some(prop =>
            !ts.isPropertyAssignment(prop) || (!ts.isIdentifier(prop.name) && !ts.isStringLiteral(prop.name)))) {
            emit(module.call, {kind: 'withheld', framework: 'NestJS', reason: 'dynamic_module_registration', owner});
            return;
        }
        const rows = {};
        for (const field of ['controllers', 'imports']) {
            const matches = metadata.properties.filter(prop => prop.name.text === field);
            const value = matches.length === 1 ? matches[0].initializer : undefined;
            if (matches.length > 1 || value && !ts.isArrayLiteralExpression(value)) {
                emit(module.call, {kind: 'withheld', framework: 'NestJS', reason: 'dynamic_module_registration', owner});
                return;
            }
            rows[field] = value ? value.elements.map(item => nodeKeys.get(declaration(item)) ?? null) : [];
        }
        emit(module.call, {kind: 'nest_module', identity: owner, ...rows, support: [module.binding.at]});
    }

    // Recognize a direct Express factory followed by a bounded chain of .use calls.
    // The entire chain must be a top-level immutable initializer or default export.
    function expressFactoryChain(expression) {
        const mounts = [];
        let current = expression;
        while (current && ts.isCallExpression(current) && !current.questionDotToken &&
            ts.isPropertyAccessExpression(current.expression) && !current.expression.questionDotToken &&
            current.expression.name.text === 'use') {
            if (mounts.length >= 32) return null;
            mounts.unshift(current);
            current = current.expression.expression;
        }
        if (!current || !ts.isCallExpression(current) || current.questionDotToken || current.arguments.length) return null;
        const binding = origin(current.expression);
        if (binding?.specifier !== 'express' || !['default', 'Router'].includes(binding.member)) return null;
        return {kind: binding.member === 'Router' ? 'router' : 'application', binding, mounts};
    }

    function emitMount(node, owner) {
        const args = node.arguments;
        const root = nodeKeys.get(owner);
        const child = [1, 2].includes(args.length) ? routerDeclaration(args[args.length - 1]) : null;
        if (owners.get(child)?.kind !== 'router' || damaged.has(child)) {
            emit(node, {kind: 'withheld', framework: 'Express', owner: root, reason: 'unresolved_router_or_middleware'});
            return;
        }
        const prefix = args.length === 2 ? literalPath(args[0], true) : '';
        emit(node, {kind: 'express_mount', owner: root, target: nodeKeys.get(child), prefix});
    }

    const usable = sources.filter(sf => !sf.parseDiagnostics?.length && results[sf.fileName.slice(virtualRoot.length)]?.status !== 'parse_error');
    for (const sf of usable) walk(sf, node => {
        const write = repeatableAssignment(node) ? node.left :
            (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) &&
                [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(node.operator) ? node.operand :
                ts.isDeleteExpression(node) ? node.expression : null;
        if (write && (ts.isPropertyAccessExpression(write) || ts.isElementAccessExpression(write)) &&
            !(commonJsExport(write) && unshadowed(write.expression, 'module'))) {
            const target = expressVariableDeclaration(write.expression);
            if (target) damaged.add(target);
            const raw = checker.getSymbolAtLocation(write.expression)?.declarations ?? [];
            for (const d of raw) if (constant(d)) damaged.add(d);
        }
        const exportDefault = ts.isExportAssignment(node) && !node.isExportEquals && ts.isSourceFile(node.parent);
        const topConst = constant(node) && ts.isSourceFile(node.parent.parent.parent);
        if ((exportDefault || topConst) && nodeKeys.has(node)) {
            const chain = expressFactoryChain(exportDefault ? node.expression : node.initializer);
            if (chain) {
                owners.set(node, chain);
                for (const call of chain.mounts) chainOwners.set(call, node);
                return;
            }
        }
        if (!ts.isVariableDeclaration(node) || !constant(node) || !nodeKeys.has(node)) return;
        const initial = node.initializer;
        if (!initial) return;
        const call = ts.isAwaitExpression(initial) ? initial.expression : initial;
        if (!ts.isCallExpression(call) || call.questionDotToken) return;
        const binding = origin(call.expression);
        if (!binding) return;
        if (binding.specifier === 'express' && ['default', 'Router'].includes(binding.member) &&
            ts.isSourceFile(node.parent.parent.parent) && !call.arguments.length) {
            owners.set(node, {kind: binding.member === 'Router' ? 'router' : 'application', binding});
        } else if (binding.specifier === '@nestjs/core' && binding.member === 'NestFactory.create' && call.arguments.length) {
            owners.set(node, {kind: 'nest_application', binding, target: nodeKeys.get(declaration(call.arguments[0])), settings: []});
        } else if (binding.specifier === 'react-dom/client' && binding.member === 'createRoot' && call.arguments.length === 1 &&
                   ts.isSourceFile(node.parent.parent.parent)) {
            renderRoots.set(node, {call, binding});
        }
    });

    // Narrow CommonJS object exports and forwarding callback factories. The source
    // is inspected, not evaluated. A forwarded callback remains a candidate.
    function topConst(node) {
        return node && constant(node) && ts.isSourceFile(node.parent.parent.parent) && !damaged.has(node);
    }
    function localBinding(expr) {
        const ds=checker.getSymbolAtLocation(expr)?.declarations ?? [];
        return ds.length===1 ? ds[0] : null;
    }
    function relativeSource(binding) {
        if (!topConst(binding)) return null;
        const arg = requiredArgument(binding.initializer);
        if (!arg || !/^\.\.?\//.test(arg.text)) return null;
        const sf = resolveSource(arg.text, binding.getSourceFile().fileName);
        return usable.includes(sf) ? sf : null;
    }
    const simpleExports = new Map();
    function objectExport(source) {
        if (!source) return null;
        if (simpleExports.has(source)) return simpleExports.get(source);
        let assignment = null, safe = true;
        walk(source, n => {
            if (ts.isIdentifier(n) && ['module','exports'].includes(n.text) &&
                !(ts.isPropertyAccessExpression(n.parent) && n.parent.name===n)) {
                const ds=checker.getSymbolAtLocation(n)?.declarations??[];
                if (!unshadowed(n,n.text) && !(n.text==='module' && ds.length===1 && ds[0]===n && commonJsExport(n.parent))) { safe=false; return; }
                const access = n.parent;
                if (n.text !== 'module' || !commonJsExport(access) || !repeatableAssignment(access.parent) ||
                    access.parent.left !== access || access.parent.operatorToken.kind !== ts.SyntaxKind.EqualsToken ||
                    !topLevel(access.parent) || assignment) safe = false;
                else assignment = access.parent;
            }
        });
        const found = safe && assignment ? assignment : null;
        simpleExports.set(source, found);
        return found;
    }
    function plainParam(p) {
        return p && ts.isParameter(p) && ts.isIdentifier(p.name) && !p.initializer && !p.dotDotDotToken;
    }
    function sameBinding(expr, decl) {
        return ts.isIdentifier(expr) && declaration(expr) === decl;
    }
    function plainCall(n) {
        return n && ts.isCallExpression(n) && !n.questionDotToken && n.arguments.every(a => !ts.isSpreadElement(a));
    }
    function memberCall(n, name, arity) {
        return plainCall(n) && n.arguments.length === arity && ts.isPropertyAccessExpression(n.expression) &&
            !n.expression.questionDotToken && n.expression.name.text === name;
    }
    function forwardingTarget(init) {
        if (!plainCall(init) || init.arguments.length !== 1 || !ts.isIdentifier(init.expression)) return null;
        const callback = init.arguments[0];
        if (!ts.isArrowFunction(callback) && !ts.isFunctionExpression(callback)) return null;
        const binding = localBinding(init.expression);
        const source = relativeSource(binding);
        const assignment = objectExport(source);
        const factory = assignment && ts.isIdentifier(assignment.right) ? declaration(assignment.right) : null;
        if (!topConst(factory) || factory.getSourceFile() !== source || factory.getEnd() > assignment.getStart() ||
            source.statements.length !== 2 || factory.parent.declarations.length !== 1) return null;
        const outer = factory.initializer;
        if (!outer || !ts.isArrowFunction(outer) || outer.parameters.length !== 1 || !plainParam(outer.parameters[0]) ||
            outer.modifiers?.length || !ts.isArrowFunction(outer.body)) return null;
        const inner = outer.body;
        if (inner.modifiers?.length || inner.parameters.length !== 3 || !inner.parameters.every(plainParam) ||
            !ts.isBlock(inner.body) || inner.body.statements.length !== 1 || !ts.isExpressionStatement(inner.body.statements[0])) return null;
        const caught = inner.body.statements[0].expression;
        if (!memberCall(caught,'catch',1)) return null;
        const resolved = caught.expression.expression;
        if (!memberCall(resolved,'resolve',1) || !unshadowed(resolved.expression.expression,'Promise')) return null;
        const invoke = resolved.arguments[0], onError = caught.arguments[0];
        if (!plainCall(invoke) || !sameBinding(invoke.expression,outer.parameters[0]) || invoke.arguments.length !== 3 ||
            !invoke.arguments.every((a,i)=>sameBinding(a,inner.parameters[i]))) return null;
        if (!ts.isArrowFunction(onError) || onError.modifiers?.length || onError.parameters.length !== 1 ||
            !plainParam(onError.parameters[0]) || !plainCall(onError.body) || onError.body.arguments.length !== 1 ||
            !sameBinding(onError.body.expression,inner.parameters[2]) || !sameBinding(onError.body.arguments[0],onError.parameters[0])) return null;
        const target = functionTarget(callback);
        return target ? {target, support:[evidence(binding),evidence(assignment),evidence(factory),evidence(init),evidence(callback)]} : null;
    }
    const namespaceSafety = new Map();
    function objectHandler(node) {
        if (!ts.isPropertyAccessExpression(node) || node.questionDotToken || !ts.isIdentifier(node.expression)) return null;
        const binding = localBinding(node.expression), source = relativeSource(binding);
        if (!source || binding.getEnd() > node.getStart()) return null;
        // Do not trust a namespace that escapes as a mutable value or is indexed dynamically.
        if (!namespaceSafety.has(binding)) {
            let safe = true;
            walk(binding.getSourceFile(), n => {
                if (n === binding.name || !ts.isIdentifier(n)) return;
                const shorthand = ts.isShorthandPropertyAssignment(n.parent) && n.parent.name === n &&
                    checker.getShorthandAssignmentValueSymbol(n.parent)?.declarations?.includes(binding);
                if ((localBinding(n) === binding || shorthand) &&
                    !(ts.isPropertyAccessExpression(n.parent) && n.parent.expression === n && !n.parent.questionDotToken)) safe = false;
            });
            namespaceSafety.set(binding,safe);
        }
        if (!namespaceSafety.get(binding)) return null;
        const assignment = objectExport(source);
        if (!assignment || !ts.isObjectLiteralExpression(assignment.right)) return null;
        const props = assignment.right.properties;
        if (props.length > 64 || props.some(p => !(ts.isShorthandPropertyAssignment(p) && !p.objectAssignmentInitializer || ts.isPropertyAssignment(p)) ||
            !ts.isIdentifier(p.name))) return null;
        if (new Set(props.map(p=>p.name.text)).size !== props.length) return null;
        const prop = props.find(p=>p.name.text === node.name.text);
        if (!prop || prop.name.text === '__proto__') return null;
        // Shorthand compiler binding must agree with the explicit local declaration.
        let value = ts.isShorthandPropertyAssignment(prop) ? checker.getShorthandAssignmentValueSymbol(prop)?.declarations : null;
        let decl = value?.length === 1 ? value[0] : ts.isPropertyAssignment(prop) && ts.isIdentifier(prop.initializer) ? declaration(prop.initializer) : null;
        let init = ts.isPropertyAssignment(prop) && !decl ? prop.initializer : topConst(decl) && decl.getSourceFile() === source && decl.getEnd() < assignment.getStart() ? decl.initializer : null;
        if (!init) return null;
        const direct = ts.isArrowFunction(init) || ts.isFunctionExpression(init) ? functionTarget(init) : null;
        const wrapped = direct ? {target:direct,support:[]} : forwardingTarget(init);
        return wrapped ? {target:wrapped.target,support:[evidence(binding),evidence(assignment),evidence(prop),...wrapped.support]} : null;
    }

    function emitRoute(site, owner, name, path, args, support = []) {
        const root = nodeKeys.get(owner);
        const last = args[args.length - 1];
        const exported = last ? commonJsHandler(last) ?? objectHandler(last) : null;
        const middleware = args.length > 1 && (ts.isArrowFunction(last) || ts.isFunctionExpression(last) || exported) &&
            args.slice(0,-1).every(arg => ts.isIdentifier(arg) || ts.isPropertyAccessExpression(arg) || ts.isCallExpression(arg));
        const target = args.length === 1 || middleware ? (exported?.target ?? functionTarget(last)) : null;
        if (path === null || !target) {
            emit(site,{kind:'withheld',framework:'Express',owner:root,reason:'unsupported_path_or_handler'}); return;
        }
        if (middleware) emit(site,{kind:'withheld',framework:'Express',owner:root,reason:'middleware_behavior_unverified'});
        emit(site,{kind:'express_route',owner:root,target,method:name.toUpperCase(),path,
            support:[...support,...(exported?.support??[]),...(middleware?args.slice(0,-1).map(evidence):[])]});
    }
    function routeChain(node) {
        if (!topLevel(node)) return false;
        let cur = node; const calls=[];
        while (plainCall(cur) && ts.isPropertyAccessExpression(cur.expression) && !cur.expression.questionDotToken && METHODS.has(cur.expression.name.text)) {
            if (calls.length >= 32) return false;
            calls.unshift(cur); cur=cur.expression.expression;
        }
        if (!calls.length || !memberCall(cur,'route',1)) return false;
        const owner=routerDeclaration(cur.expression.expression);
        if (!owners.has(owner) || !['application','router'].includes(owners.get(owner).kind) || damaged.has(owner) ||
            owner.getSourceFile()!==node.getSourceFile() || owner.getEnd()>node.getStart()) return false;
        const path=literalPath(cur.arguments[0]);
        for (const call of calls) emitRoute(call.expression.name,owner,call.expression.name.text,path,call.arguments,[evidence(cur)]);
        return true;
    }
    function routeTable(node) {
        if (!topLevel(node) || !memberCall(node,'forEach',1) || !ts.isIdentifier(node.expression.expression)) return false;
        const table=declaration(node.expression.expression), fn=node.arguments[0];
        if (!topConst(table) || table.getSourceFile()!==node.getSourceFile() || table.getEnd()>node.getStart() ||
            !table.initializer || !ts.isArrayLiteralExpression(table.initializer) || table.initializer.elements.length>32 ||
            !ts.isArrowFunction(fn) || fn.modifiers?.length || fn.parameters.length!==1 || !plainParam(fn.parameters[0]) ||
            !ts.isBlock(fn.body) || fn.body.statements.length!==1 || !ts.isExpressionStatement(fn.body.statements[0])) return false;
        let refs=0;
        if (table.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)) return false;
        walk(table.getSourceFile(), n=>{
            if(!ts.isIdentifier(n)||n===table.name) return;
            if(localBinding(n)===table || ts.isShorthandPropertyAssignment(n.parent)&&n.parent.name===n&&
                checker.getShorthandAssignmentValueSymbol(n.parent)?.declarations?.includes(table)) refs++;
        });
        if (refs!==1) return false;
        const mount=fn.body.statements[0].expression;
        if (!memberCall(mount,'use',2)) return false;
        const [pathArg,routeArg]=mount.arguments;
        if (![pathArg,routeArg].every(a=>ts.isPropertyAccessExpression(a)&&!a.questionDotToken&&sameBinding(a.expression,fn.parameters[0]))) return false;
        const owner=routerDeclaration(mount.expression.expression);
        if (!owners.has(owner)||!['application','router'].includes(owners.get(owner).kind)||damaged.has(owner)||
            owner.getSourceFile()!==node.getSourceFile()||owner.getEnd()>node.getStart()) return false;
        const rows=[];
        for (const item of table.initializer.elements) {
            if (!ts.isObjectLiteralExpression(item)||item.properties.length!==2||item.properties.some(p=>!ts.isPropertyAssignment(p)||!ts.isIdentifier(p.name))) return false;
            const path=item.properties.find(p=>p.name.text===pathArg.name.text), route=item.properties.find(p=>p.name.text===routeArg.name.text);
            if (!path||!route||path===route||!ts.isIdentifier(route.initializer)) return false;
            const prefix=literalPath(path.initializer,true), child=routerDeclaration(route.initializer);
            if (prefix===null||owners.get(child)?.kind!=='router'||damaged.has(child)) return false;
            rows.push({prefix,child,item});
        }
        for(const {prefix,child,item} of rows) emit(item,{kind:'express_mount',owner:nodeKeys.get(owner),target:nodeKeys.get(child),prefix,
            support:[evidence(table),evidence(mount),evidence(node)]});
        return true;
    }

    for (const sf of usable) walk(sf, node => {
        if (ts.isClassDeclaration(node)) collectNest(node);
        if (!ts.isCallExpression(node) || node.questionDotToken || !ts.isPropertyAccessExpression(node.expression)) return;
        if (routeTable(node) || routeChain(node)) return;
        if (chainOwners.has(node)) {
            const chainOwner = chainOwners.get(node);
            if (!damaged.has(chainOwner)) emitMount(node, chainOwner);
            return;
        }
        const receiver = node.expression.expression;
        const name = node.expression.name.text;
        const owner = routerDeclaration(receiver);
        const info = owners.get(owner);
        if (info?.kind === 'nest_application' && ['setGlobalPrefix', 'enableVersioning'].includes(name)) {
            const prefix = name === 'setGlobalPrefix' && node.arguments.length === 1 && ts.isExpressionStatement(node.parent) &&
                owner.parent.parent.parent === node.parent.parent && owner.getEnd() < node.getStart() ? literalPath(node.arguments[0], true, true) : null;
            info.settings.push({prefix, at: evidence(node)});
        } else if (info && ['application', 'router'].includes(info.kind) && (METHODS.has(name) || name === 'use')) {
            if (!topLevel(node) || owner.getSourceFile() !== sf || damaged.has(owner) || owner.getEnd() > node.getStart()) {
                emit(node, {kind: 'withheld', framework: 'Express', owner: nodeKeys.get(owner), reason: 'unsupported_receiver_or_registration_scope'});
                return;
            }
            const root = nodeKeys.get(owner);
            const args = node.arguments;
            if (name === 'use') {
                emitMount(node, owner);
            } else if (args.length >= 2) {
                emitRoute(node, owner, name, literalPath(args[0]), args.slice(1));
            }
        } else if (name === 'render' && topLevel(node)) {
            let rendered = renderRoots.get(owner);
            if (rendered && (owner.getSourceFile() !== sf || damaged.has(owner) || owner.getEnd() > node.getStart())) rendered = null;
            if (!rendered && ts.isCallExpression(receiver)) {
                const binding = origin(receiver.expression);
                if (binding?.specifier === 'react-dom/client' && binding.member === 'createRoot' && receiver.arguments.length === 1) {
                    rendered = {call: receiver, binding};
                }
            }
            if (!rendered) return;
            const target = node.arguments.length === 1 ? reactComponent(node.arguments[0]) : null;
            if (target) emit(node, {kind: 'react_render', target, support: [rendered.binding.at, evidence(rendered.call)]});
            else emit(node, {kind: 'withheld', framework: 'React', reason: 'unresolved_root_component'});
        }
    });

    for (const [owner, info] of owners) {
        if (damaged.has(owner)) continue;
        if (info.kind === 'nest_application') {
            const statement = owner.parent.parent;
            const block = statement.parent;
            const bootstrap = ts.isBlock(block) ? nestBootstrapSite(block.parent) : null;
            const registered = ts.isSourceFile(block) || Boolean(bootstrap);
            const prefix = info.settings.length === 0 ? '' : info.settings.length === 1 ? info.settings[0].prefix : null;
            emit(owner, {kind: 'nest_application', identity: nodeKeys.get(owner), target: info.target, prefix, registered,
                support: [info.binding.at, ...(bootstrap ? [evidence(bootstrap)] : []), ...info.settings.map(setting => setting.at)]});
        } else {
            emit(owner, {kind: 'express_owner', identity: nodeKeys.get(owner), owner_type: info.kind, support: [info.binding.at]});
        }
    }
};
