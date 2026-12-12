'use strict';

const Homey = require('homey');

module.exports = class MyApp extends Homey.App {

  async onInit() {
    this.log('MyApp has been initialized');
  }

};
