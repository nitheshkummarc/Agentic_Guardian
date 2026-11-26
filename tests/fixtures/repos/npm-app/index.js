const _ = require('lodash');
const debug = require('debug')('app');

debug(_.pick({ a: 1 }, 'a'));
