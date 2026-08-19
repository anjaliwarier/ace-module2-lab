/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'
import * as esprima from 'esprima'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

const FORBIDDEN_WORDS = new Set([
  'constructor',
  'prototype',
  '__proto__',
  'process',
  'global',
  'require',
  'Function',
  'eval',
  'exec',
  'execSync',
  'spawn',
  'child_process',
  'mainModule'
])

function checkNode (node: any): void {
  if (!node || typeof node !== 'object') {
    return
  }

  // Check for forbidden identifiers
  if (node.type === 'Identifier' && FORBIDDEN_WORDS.has(node.name)) {
    throw new Error(`Blocked forbidden identifier: ${node.name}`)
  }

  // Block any computed member expressions to prevent dynamic property resolution (e.g. obj[expr])
  if (node.type === 'MemberExpression' && node.computed === true) {
    throw new Error('Blocked computed member expression to prevent sandbox breakout.')
  }

  // Also block any Property where the key matches forbidden words
  if (node.type === 'Property') {
    if (node.key) {
      if (node.key.type === 'Identifier' && FORBIDDEN_WORDS.has(node.key.name)) {
        throw new Error(`Blocked forbidden key: ${node.key.name}`)
      }
      if (node.key.type === 'Literal' && typeof node.key.value === 'string' && FORBIDDEN_WORDS.has(node.key.value)) {
        throw new Error(`Blocked forbidden key: ${node.key.value}`)
      }
    }
  }

  // Recursively check all child properties of this node
  for (const key of Object.keys(node)) {
    const value = node[key]
    if (Array.isArray(value)) {
      for (const item of value) {
        checkNode(item)
      }
    } else if (value && typeof value === 'object') {
      checkNode(value)
    }
  }
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        // Validate code structure via Esprima AST to prevent RCE / sandbox escape
        const tree = esprima.parseScript(orderLinesData)
        checkNode(tree)

        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
